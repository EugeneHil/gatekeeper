#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <streambuf>
#include <string>
#include <vector>

#include "peer_views.hpp"
#include "policy.hpp"
#include "process.hpp"
#include "resolver_activation.hpp"

namespace fs = std::filesystem;
using gatekeeper::ActivationOutcome;
using gatekeeper::ActivationStep;
using gatekeeper::ActivatorOptions;
using gatekeeper::Commander;
using gatekeeper::CommandResult;
using gatekeeper::DnsAnswer;
using gatekeeper::PeerPolicy;
using gatekeeper::Policy;
using gatekeeper::ResolverActivator;
using gatekeeper::ResolverProbe;

namespace {

CommandResult ok(const std::string& output = "") { return {0, output}; }

CommandResult failing(const std::string& output) { return {1, output}; }

// Records every invocation; a test can look at the files the validator was
// shown before the activation moves or removes them.
class FakeCommander : public Commander {
 public:
  CommandResult run(const std::vector<std::string>& arguments, std::chrono::milliseconds) override {
    calls_.push_back(arguments);
    if (inspect_) {
      inspect_(arguments);
    }
    const auto found = responses_.find(key(arguments.front(), arguments.back()));
    return found != responses_.end() ? found->second : ok();
  }
  void respond(const std::string& program, const std::string& last_argument, CommandResult result) {
    responses_[key(program, last_argument)] = std::move(result);
  }
  void before_run(std::function<void(const std::vector<std::string>&)> inspect) {
    inspect_ = inspect;
  }
  std::vector<std::string> programs() const {
    std::vector<std::string> names;
    for (const auto& call : calls_) {
      names.push_back(fs::path(call.front()).filename().string());
    }
    return names;
  }

 private:
  static std::string key(const std::string& program, const std::string& last_argument) {
    return fs::path(program).filename().string() + ":" +
           fs::path(last_argument).filename().string();
  }
  std::map<std::string, CommandResult> responses_;
  std::vector<std::vector<std::string>> calls_;
  std::function<void(const std::vector<std::string>&)> inspect_;
};

class FakeProbe : public ResolverProbe {
 public:
  DnsAnswer query_a(const std::string&, std::uint16_t, const std::string&, bool,
                    std::chrono::milliseconds) override {
    ++queries_;
    DnsAnswer answer;
    answer.answered = true;
    answer.rcode = "NXDOMAIN";
    return answer;
  }
  int queries_ = 0;
};

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_file(const fs::path& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary);
  out << content;
}

bool file_exists(const fs::path& path) {
  std::error_code ec;
  return static_cast<bool>(fs::exists(path, ec));
}

std::shared_ptr<const Policy> policy_with(const std::string& domain, const std::string& action) {
  const std::string json =
      R"({"version":1,"rules":[{"domain":")" + domain + R"(","action":")" + action + R"("}]})";
  std::string error;
  auto policy = Policy::from_json(json, error);
  EXPECT_NE(policy, nullptr) << error;
  return policy;
}

PeerPolicy peer(const std::string& address, const std::string& domain, const std::string& action) {
  return {address, policy_with(domain, action)};
}

const char* kTemplate =
    "# resolver config for the candidate\n"
    "server:\n"
    "  interface: {{listen}}\n"
    "exceptions: {{exceptions_zone}}\n"
    "blocks: {{blocks_zone}}\n"
    "{{peer_access}}"
    "{{peer_views}}";

const char* kPreviousConfig = "# the config in force before\nserver:\n\tinterface: 127.0.0.1\n";

}  // namespace

// Per-peer activation (ADR 0007, point 5): the zone pairs of the peers and of
// the fallback view take the same path as the global pair - render, validate,
// rename, reload, confirm, roll back - and the resolver config gains the views
// the validator saw.
class PeerActivationTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() /
          ("gatekeeper-peer-activation-test-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(dir / "state", ec);
    ASSERT_FALSE(ec) << ec.message();
    write_file(dir / "unbound.conf.in", kTemplate);
    write_file(dir / "state" / "exceptions.rpz", "; previous exceptions\n");
    write_file(dir / "state" / "blocks.rpz", "; previous blocks\n");
    write_file(dir / "unbound.conf", kPreviousConfig);

    options.checkconf = (dir / "unbound-checkconf").string();
    options.control = (dir / "unbound-control").string();
    options.resolver_conf = (dir / "unbound.conf").string();
    options.conf_template_path = (dir / "unbound.conf.in").string();
    options.template_values = {{"listen", "127.0.0.1"}};
    options.exceptions_zone = (dir / "state" / "exceptions.rpz").string();
    options.blocks_zone = (dir / "state" / "blocks.rpz").string();
    options.candidate_dir = (dir / "candidates").string();
    options.confirm_timeout = std::chrono::milliseconds(300);
    options.probe_host = "127.0.0.1";
    options.probe_port = 5302;
    options.probe_blocked = "example.test";
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  ActivationOutcome activate(FakeCommander& commander, FakeProbe& probe,
                             const std::vector<PeerPolicy>& peers) {
    ResolverActivator activator(options, commander, probe);
    return activator.activate(*policy_with("example.test", "block"), peers, 42);
  }
  fs::path state(const std::string& name) const { return dir / "state" / name; }

  fs::path dir;
  ActivatorOptions options;
};

TEST_F(PeerActivationTest, AnAcceptedActivationInstallsEveryZonePairAndTheConfigWithViews) {
  FakeCommander commander;
  FakeProbe probe;
  std::string candidate_config;
  std::vector<std::string> validated_zonefiles;
  commander.before_run([&](const std::vector<std::string>& arguments) {
    if (fs::path(arguments.front()).filename() == "unbound-checkconf") {
      candidate_config = read_file(arguments.back());
      std::istringstream in(candidate_config);
      std::string line;
      while (std::getline(in, line)) {
        if (line.rfind("\t\tzonefile:", 0) == 0) {
          validated_zonefiles.push_back(line);
        }
      }
    }
  });

  const ActivationOutcome done = activate(
      commander, probe,
      {peer("10.0.0.2", "example.test", "block"), peer("10.0.0.3", "later.test", "block")});

  ASSERT_TRUE(done.accepted) << done.detail;
  // The validator saw every candidate: this template names the global pair
  // on its own lines; the six zonefiles are both peers' pairs and the fallback's.
  ASSERT_EQ(validated_zonefiles.size(), 6U) << candidate_config;
  const std::string global_candidate =
      (fs::path(options.candidate_dir) / "exceptions.rpz.candidate").string();
  EXPECT_NE(candidate_config.find(global_candidate), std::string::npos) << candidate_config;
  EXPECT_NE(candidate_config.find("access-control-view: 10.0.0.3/32 gatekeeper_peer_10-0-0-3"),
            std::string::npos)
      << candidate_config;
  // Each peer's pair carries that peer's policy and serial.
  const std::string peer_blocks = read_file(state("10-0-0-3.blocks.rpz"));
  EXPECT_NE(peer_blocks.find("later.test.10-0-0-3.blocks.rpz.gatekeeper.test."), std::string::npos)
      << peer_blocks;
  EXPECT_NE(peer_blocks.find("( 42 "), std::string::npos) << peer_blocks;
  EXPECT_EQ(read_file(state("10-0-0-2.blocks.rpz")).find("later.test"), std::string::npos);
  // Every view reads the resolver's own zones too, so those stay empty while
  // peers are enrolled: a peer sees its policy and nothing else.
  EXPECT_EQ(read_file(state("blocks.rpz")).find("CNAME"), std::string::npos);
  EXPECT_NE(read_file(state("blocks.rpz")).find(" IN SOA "), std::string::npos);
  // The fallback view's zones are empty: an unknown address resolves freely.
  EXPECT_EQ(read_file(state("default.blocks.rpz")).find("CNAME"), std::string::npos);
  EXPECT_EQ(read_file(state("default.exceptions.rpz")).find("CNAME"), std::string::npos);
  // The installed config names the active files, not the candidates.
  const std::string installed = read_file(dir / "unbound.conf");
  EXPECT_NE(installed.find("access-control-view: 10.0.0.2/32 gatekeeper_peer_10-0-0-2"),
            std::string::npos)
      << installed;
  EXPECT_NE(installed.find("zonefile: \"" + state("10-0-0-2.blocks.rpz").string() + "\""),
            std::string::npos)
      << installed;
  EXPECT_EQ(installed.find(".candidate"), std::string::npos) << installed;
  // Validate, reload, confirm on the control channel; no behaviour probe,
  // because its source address belongs to no enrolled peer.
  const std::vector<std::string> order = commander.programs();
  ASSERT_EQ(order.size(), 3U);
  EXPECT_EQ(order[0], "unbound-checkconf");
  EXPECT_EQ(order[1], "unbound-control");
  EXPECT_EQ(order[2], "unbound-control");
  EXPECT_EQ(probe.queries_, 0);
  std::error_code ec;
  EXPECT_TRUE(fs::is_empty(options.candidate_dir, ec)) << ec.message();
}

TEST_F(PeerActivationTest, ARejectedValidationLeavesTheConfigAndThePeerFilesAlone) {
  FakeCommander commander;
  FakeProbe probe;
  commander.respond(options.checkconf, "candidate.conf", failing("candidate.conf:9: error: x"));

  const ActivationOutcome done = activate(commander, probe, {peer("10.0.0.2", "a.test", "block")});

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kValidate);
  EXPECT_EQ(read_file(dir / "unbound.conf"), kPreviousConfig);
  EXPECT_FALSE(file_exists(state("10-0-0-2.blocks.rpz")));
  EXPECT_FALSE(file_exists(state("default.blocks.rpz")));
  EXPECT_EQ(read_file(state("blocks.rpz")), "; previous blocks\n");
  EXPECT_EQ(commander.programs().size(), 1U);
  std::error_code ec;
  EXPECT_TRUE(fs::is_empty(options.candidate_dir, ec)) << ec.message();
}

TEST_F(PeerActivationTest, AFailedReloadRestoresTheConfigAndEveryPreviousFile) {
  write_file(state("10-0-0-2.blocks.rpz"), "; previous peer blocks\n");
  write_file(state("default.blocks.rpz"), "; previous default blocks\n");
  FakeCommander commander;
  FakeProbe probe;
  commander.respond(options.control, "reload", failing("reload failed"));

  const ActivationOutcome done =
      activate(commander, probe,
               {peer("10.0.0.2", "a.test", "block"), peer("10.0.0.3", "later.test", "block")});

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kReload);
  EXPECT_EQ(read_file(dir / "unbound.conf"), kPreviousConfig);
  EXPECT_EQ(read_file(state("10-0-0-2.blocks.rpz")), "; previous peer blocks\n");
  EXPECT_EQ(read_file(state("default.blocks.rpz")), "; previous default blocks\n");
  EXPECT_EQ(read_file(state("blocks.rpz")), "; previous blocks\n");
  // A peer that had no files before has none after the rollback.
  EXPECT_FALSE(file_exists(state("10-0-0-3.blocks.rpz")));
  // The rollback reloads the previous configuration.
  const std::vector<std::string> order = commander.programs();
  ASSERT_EQ(order.size(), 3U);
  EXPECT_EQ(order[2], "unbound-control");
}

TEST_F(PeerActivationTest, WithoutPeersTheConfigIsLeftAlone) {
  FakeCommander commander;
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe, {});

  ASSERT_TRUE(done.accepted) << done.detail;
  EXPECT_EQ(read_file(dir / "unbound.conf"), kPreviousConfig);
  EXPECT_FALSE(file_exists(state("default.blocks.rpz")));
  EXPECT_EQ(probe.queries_, 2);  // UDP, then the TCP confirmation
}

TEST_F(PeerActivationTest, RemovingTheLastPeerTakesTheViewsOutOfTheConfig) {
  // The previous activation enrolled a peer, so the config in force has views.
  {
    FakeCommander commander;
    FakeProbe probe;
    ASSERT_TRUE(activate(commander, probe, {peer("10.0.0.2", "a.test", "block")}).accepted);
  }
  ASSERT_NE(read_file(dir / "unbound.conf").find("access-control-view"), std::string::npos);

  FakeCommander commander;
  FakeProbe probe;
  const ActivationOutcome done = activate(commander, probe, {});

  ASSERT_TRUE(done.accepted) << done.detail;
  const std::string installed = read_file(dir / "unbound.conf");
  EXPECT_EQ(installed.find("access-control-view"), std::string::npos) << installed;
  EXPECT_EQ(installed.find("view:"), std::string::npos) << installed;
  EXPECT_EQ(installed.find("example.test"), std::string::npos);  // no zone content in the config
  EXPECT_EQ(probe.queries_, 2);
}

TEST_F(PeerActivationTest, ATemplateWithoutThePeerPlaceholdersIsRejectedBeforeAnythingRuns) {
  write_file(dir / "unbound.conf.in",
             "server:\n\tinterface: {{listen}}\nexceptions: {{exceptions_zone}}\n"
             "blocks: {{blocks_zone}}\n");
  FakeCommander commander;
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe, {peer("10.0.0.2", "a.test", "block")});

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kValidate);
  EXPECT_NE(done.detail.find("{{peer_access}}"), std::string::npos) << done.detail;
  EXPECT_TRUE(commander.programs().empty());
  EXPECT_EQ(read_file(dir / "unbound.conf"), kPreviousConfig);
}

TEST_F(PeerActivationTest, AnInvalidPeerIsRejectedBeforeAnythingRuns) {
  FakeCommander commander;
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe, {peer("peer.example", "a", "block")});
  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kValidate);
  EXPECT_NE(done.detail.find("peer.example"), std::string::npos) << done.detail;

  const ActivationOutcome without_policy =
      activate(commander, probe, {PeerPolicy{"10.0.0.2", nullptr}});
  EXPECT_FALSE(without_policy.accepted);
  EXPECT_EQ(without_policy.failed_at, ActivationStep::kValidate);
  EXPECT_TRUE(commander.programs().empty());
  EXPECT_EQ(read_file(state("blocks.rpz")), "; previous blocks\n");
}
