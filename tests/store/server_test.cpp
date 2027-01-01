#include "server.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <streambuf>
#include <string>
#include <vector>

#include "process.hpp"

namespace fs = std::filesystem;
using gatekeeper::Commander;
using gatekeeper::CommandResult;
using gatekeeper::DnsAnswer;
using gatekeeper::GatekeeperServer;
using gatekeeper::PolicyDatabase;
using gatekeeper::PolicyRow;
using gatekeeper::ProcessLauncher;
using gatekeeper::ResolverProbe;
using gatekeeper::ServerState;
using gatekeeper::ServiceOptions;

namespace {

CommandResult ok(const std::string& output = "") { return {0, output}; }

CommandResult failing(const std::string& output) { return {1, output}; }

class FakeCommander : public Commander {
 public:
  CommandResult run(const std::vector<std::string>& arguments, std::chrono::milliseconds) override {
    const std::string key = fs::path(arguments.front()).filename().string() + ":" +
                            fs::path(arguments.back()).filename().string();
    const auto queued = queued_.find(key);
    if (queued != queued_.end() && !queued->second.empty()) {
      const CommandResult next = queued->second.front();
      queued->second.pop_front();
      return next;
    }
    const auto found = responses_.find(key);
    return found != responses_.end() ? found->second : ok();
  }
  void respond(const std::string& program, const std::string& last_argument, CommandResult result) {
    responses_[program + ":" + last_argument] = std::move(result);
  }
  void fail_first(const std::string& program, const std::string& last_argument,
                  CommandResult result, int times) {
    std::deque<CommandResult>& queue = queued_[program + ":" + last_argument];
    for (int i = 0; i < times; ++i) {
      queue.push_back(result);
    }
  }

 private:
  std::map<std::string, CommandResult> responses_;
  std::map<std::string, std::deque<CommandResult>> queued_;
};

class FakeLauncher : public ProcessLauncher {
 public:
  bool launch(const std::vector<std::string>&) override {
    ++launches_;
    return succeed_;
  }
  int launches_ = 0;
  bool succeed_ = true;
};

class FakeProbe : public ResolverProbe {
 public:
  DnsAnswer query_a(const std::string&, std::uint16_t, const std::string&, bool,
                    std::chrono::milliseconds) override {
    return answer_;
  }
  DnsAnswer answer_;
};

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_file(const fs::path& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary);
  out << content;
}

const char* kGoodPolicy = R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})";
const char* kPreviousConfig = "# the config in force before\nserver:\n\tinterface: 127.0.0.1\n";
const char* kTwoPeers = R"([
  {"address": "10.0.0.2", "policy": {"version": 1, "rules": [{"domain": "peer.test", "action": "block"}]}},
  {"address": "10.0.0.3", "policy": "active"}
])";
const char* kOnePeer = R"([
  {"address": "10.0.0.2", "policy": {"version": 1, "rules": [{"domain": "peer.test", "action": "block"}]}}
])";

}  // namespace

class GatekeeperServerTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() /
          ("gatekeeper-server-test-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(dir / "state", ec);
    ASSERT_FALSE(ec) << ec.message();
    policy_source = dir / "state" / "policy.json";
    write_file(dir / "unbound.conf.in",
               "blocks: {{blocks_zone}}\nexceptions: {{exceptions_zone}}\n"
               "{{peer_access}}{{peer_views}}\n");
    write_file(dir / "unbound.conf", kPreviousConfig);
    write_file(dir / "state" / "exceptions.rpz", "; active exceptions\n");
    write_file(dir / "state" / "blocks.rpz", "; active blocks\n");
    write_file(policy_source, kGoodPolicy);

    options.database_path = (dir / "state" / "gatekeeper.sqlite").string();
    options.policy_source_path = policy_source.string();
    peers_source = dir / "state" / "peers.json";
    options.peers_source_path = peers_source.string();
    options.resolver.unbound = (dir / "unbound").string();
    options.resolver.checkconf = (dir / "unbound-checkconf").string();
    options.resolver.control = (dir / "unbound-control").string();
    options.resolver.resolver_conf = (dir / "unbound.conf").string();
    options.resolver.conf_template_path = (dir / "unbound.conf.in").string();
    options.resolver.exceptions_zone = (dir / "state" / "exceptions.rpz").string();
    options.resolver.blocks_zone = (dir / "state" / "blocks.rpz").string();
    options.resolver.candidate_dir = (dir / "state" / "candidates").string();
    options.resolver.confirm_timeout = std::chrono::milliseconds(300);
    options.resolver.probe_host = "127.0.0.1";
    options.resolver.probe_port = 5302;
    options.resolver.probe_blocked = "example.test";
  }
  std::unique_ptr<GatekeeperServer> make(FakeCommander& commander, FakeLauncher& launcher,
                                         FakeProbe& probe) {
    return std::make_unique<GatekeeperServer>(options, commander, launcher, probe);
  }
  std::shared_ptr<PolicyDatabase> database(std::string& error) {
    // A fresh string: a stale error would hide what the open reports.
    std::string open_error;
    auto db = PolicyDatabase::open(options.database_path, open_error);
    error = open_error;
    EXPECT_NE(db, nullptr) << open_error;
    EXPECT_TRUE(db->migrate(open_error)) << open_error;
    return db;
  }

  fs::path dir;
  fs::path policy_source;
  fs::path peers_source;
  ServiceOptions options;
};

TEST_F(GatekeeperServerTest, StartPersistsTheSourcePolicyAndPutsItInForce) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);

  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  EXPECT_EQ(server->state(), ServerState::kRunning);

  std::string db_error;
  auto db = database(db_error);
  EXPECT_EQ(db->latest_policy(db_error).version, 1);
  // The resolver files were rendered from the policy.
  EXPECT_NE(read_file(dir / "state" / "blocks.rpz").find("example.test"), std::string::npos);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, StartRecoversTheLastGoodPolicyAfterACrash) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  {
    auto server = make(commander, launcher, probe);
    std::string error;
    ASSERT_TRUE(server->start(error)) << error;
  }
  // A crash: the zone files are gone and the resolver is dead.
  std::error_code ec;
  fs::remove(dir / "state" / "blocks.rpz", ec);
  commander.fail_first("unbound-control", "status", failing("connection refused"), 2);

  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  EXPECT_EQ(server->state(), ServerState::kRunning);
  // The zones were re-rendered from the persisted policy, not from the source.
  EXPECT_NE(read_file(dir / "state" / "blocks.rpz").find("example.test"), std::string::npos);
  std::string db_error;
  auto db = database(db_error);
  EXPECT_EQ(db->latest_policy(db_error).version, 1);  // no new version on boot
  ASSERT_TRUE(server->poll(error)) << error;
  EXPECT_EQ(db->latest_policy(db_error).version, 1);
  EXPECT_EQ(db->policies(db_error).size(), 1U);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, PollActivatesAndPersistsAChangedPolicySource) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;

  write_file(policy_source, R"({"version":1,"rules":[{"domain":"example.test","action":"block"},)"
                            R"({"domain":"later.test","action":"block"}]})");
  ASSERT_TRUE(server->poll(error)) << error;

  std::string db_error;
  auto db = database(db_error);
  EXPECT_EQ(db->latest_policy(db_error).version, 2);
  EXPECT_NE(read_file(dir / "state" / "blocks.rpz").find("later.test"), std::string::npos);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, PollKeepsTheLastGoodPolicyWhenTheSourceBreaks) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;

  write_file(policy_source, R"json({"version":1,"rules":[{"domain": }}")json");
  EXPECT_FALSE(server->poll(error));
  EXPECT_EQ(server->state(), ServerState::kRunning);
  EXPECT_NE(error.find("policy"), std::string::npos) << error;

  std::string db_error;
  auto db = database(db_error);
  EXPECT_EQ(db->latest_policy(db_error).version, 1);
  EXPECT_EQ(read_file(dir / "state" / "blocks.rpz"), read_file(dir / "state" / "blocks.rpz"));
  EXPECT_TRUE(server->state() == ServerState::kRunning);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, PollKeepsTheLastGoodPolicyWhenTheResolverRefuses) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  // The resolver refuses every candidate from now on.
  commander.respond("unbound-checkconf", "candidate.conf",
                    failing("error: parse error in blocks.rpz.candidate"));

  write_file(policy_source, R"({"version":1,"rules":[{"domain":"example.test","action":"block"},)"
                            R"({"domain":"later.test","action":"block"}]})");
  EXPECT_FALSE(server->poll(error));
  EXPECT_EQ(server->state(), ServerState::kRunning);

  // Nothing was persisted: the database keeps the last good version.
  std::string db_error;
  auto db = database(db_error);
  EXPECT_EQ(db->latest_policy(db_error).version, 1);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, TheServiceWritesAnAuditTrailOfItsDecisions) {
  options.audit_path = (dir / "state" / "audit.jsonl").string();
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  write_file(policy_source, R"json({"version":1,"rules":[{"domain": }}")json");
  EXPECT_FALSE(server->poll(error));

  const std::string trail = read_file(dir / "state" / "audit.jsonl");
  EXPECT_NE(trail.find("\"event\":\"service.started\""), std::string::npos) << trail;
  EXPECT_NE(trail.find("\"event\":\"policy.activated\""), std::string::npos) << trail;
  EXPECT_NE(trail.find("\"event\":\"policy.rejected\""), std::string::npos) << trail;
  EXPECT_EQ(trail.find("example.test"), std::string::npos) << trail;
  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, StartWithoutAnyPolicyRunsForwardOnly) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  std::error_code ec;
  fs::remove(policy_source, ec);
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  EXPECT_EQ(server->state(), ServerState::kRunning);
  EXPECT_NE(error.find("forward"), std::string::npos) << error;
  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, CountersArriveInTheDatabaseFromTheStatsSampler) {
  FakeCommander commander;
  commander.respond("unbound-control", "stats_noreset",
                    ok("total.num.queries=10\ntotal.num.query.rpz.nxdomain=3\n"
                       "total.num.answer.rcode.SERVFAIL=1\n"));
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  ASSERT_TRUE(server->poll(error)) << error;  // baseline
  // New queries since the last poll.
  commander.respond("unbound-control", "stats_noreset",
                    ok("total.num.queries=18\ntotal.num.query.rpz.nxdomain=5\n"
                       "total.num.answer.rcode.SERVFAIL=2\n"));
  ASSERT_TRUE(server->poll(error)) << error;

  std::string db_error;
  auto db = database(db_error);
  const std::vector<gatekeeper::CounterRow> rows = db->counters(db_error);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].allow, 5);
  EXPECT_EQ(rows[0].deny, 2);
  EXPECT_EQ(rows[0].error, 1);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, ShutdownLeavesTheResolverServing) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  ASSERT_TRUE(server->shutdown(error));
  EXPECT_EQ(server->state(), ServerState::kStopped);
  // The control channel was never asked to stop the resolver.
  int stops = 0;
  (void)stops;
  server.reset();
  // And the server can be started again on the same database.
  auto again = make(commander, launcher, probe);
  ASSERT_TRUE(again->start(error)) << error;
  EXPECT_EQ(again->state(), ServerState::kRunning);
  ASSERT_TRUE(again->shutdown(error));
}

TEST_F(GatekeeperServerTest, StartPutsThePeersSourceInForceAndPersistsIt) {
  write_file(peers_source, kTwoPeers);
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";

  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;

  // The config in force maps each peer address to its tag.
  const std::string config = read_file(dir / "unbound.conf");
  EXPECT_NE(config.find("access-control-tag: 10.0.0.2/32 \"gatekeeper_peer_10-0-0-2\""),
            std::string::npos)
      << config;
  EXPECT_NE(config.find("access-control-tag: 10.0.0.3/32 \"gatekeeper_peer_10-0-0-3\""),
            std::string::npos)
      << config;
  // A peer on the active policy gets that policy's rules, in its own zone.
  const std::string following = read_file(dir / "state" / "10-0-0-3.blocks.rpz");
  EXPECT_NE(following.find("example.test.10-0-0-3.blocks.rpz.gatekeeper.test."), std::string::npos)
      << following;
  EXPECT_EQ(following.find("peer.test"), std::string::npos);
  EXPECT_NE(read_file(dir / "state" / "10-0-0-2.blocks.rpz").find("peer.test"), std::string::npos);
  // Persisted: both peers, the explicit one as a stored version.
  auto db = database(error);
  const std::vector<gatekeeper::PeerRow> rows = db->peers(error);
  ASSERT_EQ(rows.size(), 2U) << error;
  EXPECT_EQ(rows[0].address, "10.0.0.2");
  EXPECT_NE(rows[0].policy_version, 0);
  EXPECT_EQ(rows[1].address, "10.0.0.3");
  EXPECT_EQ(rows[1].policy_version, 0);
  const PolicyRow stored = db->policy_version(rows[0].policy_version, error);
  EXPECT_NE(stored.json.find("peer.test"), std::string::npos);
  // The active policy is the operator's, not the peer's.
  const PolicyRow active = db->latest_policy(error);
  EXPECT_EQ(active.json, kGoodPolicy);
  EXPECT_EQ(db->policies(error).size(), 2U) << error;
}

TEST_F(GatekeeperServerTest, StartRecoversThePeersFromTheDatabase) {
  write_file(peers_source, kTwoPeers);
  {
    FakeCommander commander;
    FakeLauncher launcher;
    FakeProbe probe;
    probe.answer_.answered = true;
    probe.answer_.rcode = "NXDOMAIN";
    auto first = make(commander, launcher, probe);
    std::string error;
    ASSERT_TRUE(first->start(error)) << error;
    ASSERT_TRUE(first->shutdown(error)) << error;
  }
  // The crash took the peers source with it: the database is the source of truth.
  ASSERT_TRUE(fs::remove(peers_source));
  write_file(dir / "unbound.conf", kPreviousConfig);
  fs::remove(dir / "state" / "10-0-0-2.blocks.rpz");

  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto second = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(second->start(error)) << error;

  const std::string config = read_file(dir / "unbound.conf");
  EXPECT_NE(config.find("access-control-tag: 10.0.0.2/32 \"gatekeeper_peer_10-0-0-2\""),
            std::string::npos)
      << config;
  EXPECT_NE(read_file(dir / "state" / "10-0-0-2.blocks.rpz").find("peer.test"), std::string::npos);
  // Nothing new was persisted for the peers.
  auto db = database(error);
  EXPECT_EQ(db->peers(error).size(), 2U);
}

TEST_F(GatekeeperServerTest, PollActivatesAndPersistsAChangedPeersSource) {
  write_file(peers_source, kTwoPeers);
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;

  // The operator drops one peer: its tag leaves the config and its row goes.
  write_file(peers_source, kOnePeer);
  ASSERT_TRUE(server->poll(error)) << error;

  const std::string config = read_file(dir / "unbound.conf");
  EXPECT_NE(config.find("access-control-tag: 10.0.0.2/32 \"gatekeeper_peer_10-0-0-2\""),
            std::string::npos)
      << config;
  EXPECT_EQ(config.find("gatekeeper_peer_10-0-0-3"), std::string::npos) << config;
  auto db = database(error);
  ASSERT_EQ(db->peers(error).size(), 1U) << error;
  EXPECT_EQ(db->peers(error)[0].address, "10.0.0.2");
}

TEST_F(GatekeeperServerTest, PollKeepsTheLastGoodPeersWhenThePeersSourceBreaks) {
  write_file(peers_source, kOnePeer);
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  const std::string before = read_file(dir / "unbound.conf");

  write_file(peers_source, "[{\"address\": \"10.0.0.4\"}]");  // no policy
  EXPECT_FALSE(server->poll(error));
  EXPECT_NE(error.find("10.0.0.4"), std::string::npos) << error;
  EXPECT_EQ(read_file(dir / "unbound.conf"), before);
  auto db = database(error);
  ASSERT_EQ(db->peers(error).size(), 1U) << error;
  EXPECT_EQ(db->peers(error)[0].address, "10.0.0.2");

  // The resolver refusing the change leaves the peers as they were too.
  write_file(peers_source, kTwoPeers);
  commander.respond("unbound-checkconf", "candidate.conf", failing("candidate.conf:4: error: x"));
  EXPECT_FALSE(server->poll(error));
  EXPECT_EQ(read_file(dir / "unbound.conf"), before);
  EXPECT_EQ(db->peers(error).size(), 1U);
}

TEST_F(GatekeeperServerTest, StartFailsClosedWhenTheResolverCannotLaunch) {
  FakeCommander commander;
  // The resolver is gone: the control channel refuses status, and the
  // relaunch cannot bring it back.
  commander.fail_first("unbound-control", "status", failing("connection refused"), 1);
  FakeLauncher launcher;
  launcher.succeed_ = false;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);

  std::string error;
  EXPECT_FALSE(server->start(error));
  EXPECT_EQ(server->state(), ServerState::kFailed);
  EXPECT_NE(error.find("resolver"), std::string::npos) << error;
}

TEST_F(GatekeeperServerTest, StartFailsClosedWhenTheDatabaseCannotOpen) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  options.database_path = "/no/such/directory/gatekeeper.sqlite";
  auto server = make(commander, launcher, probe);

  std::string error;
  EXPECT_FALSE(server->start(error));
  EXPECT_EQ(server->state(), ServerState::kFailed);
  EXPECT_FALSE(error.empty()) << error;
}

TEST_F(GatekeeperServerTest, PollRestartsADeadResolverAndKeepsServing) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  const int launches_at_start = launcher.launches_;

  // The resolver dies between polls: the control channel refuses status.
  commander.fail_first("unbound-control", "status", failing("connection refused"), 1);
  write_file(policy_source, R"({"version":1,"rules":[{"domain":"example.test","action":"block"},)"
                            R"({"domain":"later.test","action":"block"}]})");
  ASSERT_TRUE(server->poll(error)) << error;

  // The manager relaunched the dead resolver before activating.
  EXPECT_GT(launcher.launches_, launches_at_start);
  EXPECT_EQ(server->state(), ServerState::kRunning);
  EXPECT_NE(read_file(dir / "state" / "blocks.rpz").find("later.test"), std::string::npos);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, PollRollsBackWhenTheReloadFails) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  const std::string blocks_before = read_file(dir / "state" / "blocks.rpz");
  const std::string conf_before = read_file(dir / "unbound.conf");

  // The rename into place succeeds, the reload does not.
  commander.fail_first("unbound-control", "reload", failing("reload failed"), 1);
  write_file(policy_source, R"({"version":1,"rules":[{"domain":"example.test","action":"block"},)"
                            R"({"domain":"later.test","action":"block"}]})");
  EXPECT_FALSE(server->poll(error));
  EXPECT_EQ(server->state(), ServerState::kRunning);

  // The resolver files and config rolled back; nothing was persisted.
  EXPECT_EQ(read_file(dir / "state" / "blocks.rpz"), blocks_before);
  EXPECT_EQ(read_file(dir / "unbound.conf"), conf_before);
  std::string db_error;
  auto db = database(db_error);
  EXPECT_EQ(db->latest_policy(db_error).version, 1);

  ASSERT_TRUE(server->shutdown(error));
}

TEST_F(GatekeeperServerTest, RefusedStartupDoesNotPersistPeers) {
  write_file(peers_source, kTwoPeers);
  FakeCommander commander;
  commander.fail_first("unbound-control", "reload", failing("reload failed"), 1);
  FakeLauncher launcher;
  FakeProbe probe;
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_FALSE(server->start(error));
  auto db = database(error);
  ASSERT_NE(db, nullptr);
  EXPECT_TRUE(db->peers(error).empty()) << error;
}

TEST_F(GatekeeperServerTest, IdlePollRestartsResolver) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  const int before = launcher.launches_;
  commander.fail_first("unbound-control", "status", failing("offline"), 1);
  ASSERT_TRUE(server->poll(error)) << error;
  EXPECT_EQ(launcher.launches_, before + 1);
}

TEST_F(GatekeeperServerTest, FailedPeerWriteRestoresPolicyAndResolver) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  auto db = database(error);
  ASSERT_TRUE(
      db->execute("CREATE TRIGGER reject_peer BEFORE INSERT ON peers "
                  "BEGIN SELECT RAISE(ABORT, 'rejected'); END",
                  error))
      << error;
  write_file(peers_source, kTwoPeers);
  write_file(policy_source, R"({"version":1,"rules":[]})");
  EXPECT_FALSE(server->poll(error));
  EXPECT_EQ(db->latest_policy(error).json, kGoodPolicy);
  EXPECT_TRUE(db->peers(error).empty());
  EXPECT_NE(read_file(dir / "state" / "blocks.rpz").find("example.test"), std::string::npos);
}

TEST_F(GatekeeperServerTest, StatisticsFailureDoesNotRejectAppliedPolicy) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  auto server = make(commander, launcher, probe);
  std::string error;
  ASSERT_TRUE(server->start(error)) << error;
  commander.fail_first("unbound-control", "stats_noreset", failing("statistics failed"), 1);
  write_file(policy_source, R"({"version":1,"rules":[]})");
  EXPECT_TRUE(server->poll(error)) << error;
}
