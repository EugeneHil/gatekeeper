#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <streambuf>
#include <string>
#include <vector>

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
using gatekeeper::Policy;
using gatekeeper::ResolverActivator;
using gatekeeper::ResolverProbe;

namespace {

CommandResult ok(const std::string& output = "") { return {0, output}; }

CommandResult failing(const std::string& output) { return {1, output}; }

// Records every invocation and replays canned results per program and last
// argument, so reload and status can fail separately.
class FakeCommander : public Commander {
 public:
  CommandResult run(const std::vector<std::string>& arguments, std::chrono::milliseconds) override {
    calls_.push_back(arguments);
    const auto found =
        responses_.find(key(program_of(arguments), fs::path(arguments.back()).filename().string()));
    return found != responses_.end() ? found->second : ok();
  }
  void respond(const std::string& program, const std::string& last_argument, CommandResult result) {
    responses_[key(program, last_argument)] = std::move(result);
  }
  const std::vector<std::vector<std::string>>& calls() const { return calls_; }
  std::vector<std::string> programs() const {
    std::vector<std::string> names;
    for (const auto& call : calls_) {
      names.push_back(program_of(call));
    }
    return names;
  }

 private:
  static std::string program_of(const std::vector<std::string>& arguments) {
    return fs::path(arguments.front()).filename().string();
  }
  static std::string key(const std::string& program, const std::string& last_argument) {
    return program + ":" + last_argument;
  }
  std::map<std::string, CommandResult> responses_;
  std::vector<std::vector<std::string>> calls_;
};

// Answers every query the same way.
class FakeProbe : public ResolverProbe {
 public:
  DnsAnswer query_a(const std::string&, std::uint16_t, const std::string&, bool,
                    std::chrono::milliseconds) override {
    ++queries_;
    return answer_;
  }
  DnsAnswer answer_;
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

std::shared_ptr<const Policy> policy_with(const std::string& domain, const std::string& action) {
  const std::string json =
      R"({"version":1,"rules":[{"domain":")" + domain + R"(","action":")" + action + R"("}]})";
  std::string error;
  auto policy = Policy::from_json(json, error);
  EXPECT_NE(policy, nullptr) << error;
  return policy;
}

const char* kTemplate =
    "# resolver config for the candidate\n"
    "server:\n"
    "  interface: {{listen}}\n"
    "exceptions: {{exceptions_zone}}\n"
    "blocks: {{blocks_zone}}\n";

}  // namespace

class ResolverActivatorTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() /
          ("gatekeeper-activator-test-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(dir / "state", ec);
    ASSERT_FALSE(ec) << ec.message();
    write_file(dir / "unbound.conf.in", kTemplate);

    // The policy in force before the activation: two zone files with known content.
    write_file(exceptions_zone(), "; previous exceptions\n");
    write_file(blocks_zone(), "; previous blocks\n");

    options.checkconf = (dir / "unbound-checkconf").string();
    options.control = (dir / "unbound-control").string();
    options.resolver_conf = (dir / "unbound.conf").string();
    options.conf_template_path = (dir / "unbound.conf.in").string();
    options.template_values = {{"listen", "127.0.0.1"}};
    options.exceptions_zone = exceptions_zone().string();
    options.blocks_zone = blocks_zone().string();
    options.candidate_dir = (dir / "candidates").string();
    options.confirm_timeout = std::chrono::milliseconds(400);
    options.probe_host = "127.0.0.1";
    options.probe_port = 5302;
    options.probe_blocked = "example.test";
  }
  fs::path exceptions_zone() const { return dir / "state" / "exceptions.rpz"; }
  fs::path blocks_zone() const { return dir / "state" / "blocks.rpz"; }
  ActivationOutcome activate(FakeCommander& commander, FakeProbe& probe) {
    ResolverActivator activator(options, commander, probe);
    return activator.activate(*policy_with("example.test", "block"), 42);
  }

  fs::path dir;
  ActivatorOptions options;
};

TEST_F(ResolverActivatorTest, AcceptedActivationValidatesBeforeItRenamesOrReloads) {
  FakeCommander commander;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";

  const ActivationOutcome done = activate(commander, probe);

  ASSERT_TRUE(done.accepted) << done.detail;
  EXPECT_TRUE(done.detail.find("42") != std::string::npos) << done.detail;
  // The candidate zone files are in place now and carry the new policy.
  EXPECT_NE(read_file(blocks_zone()).find("example.test"), std::string::npos);
  EXPECT_NE(read_file(blocks_zone()).find("( 42 "), std::string::npos) << read_file(blocks_zone());
  // Nothing is renamed or reloaded before the validator accepted the candidate.
  const std::vector<std::string> order = commander.programs();
  ASSERT_EQ(order.size(), 3U);
  EXPECT_EQ(order[0], "unbound-checkconf");
  EXPECT_EQ(order[1], "unbound-control");  // reload
  EXPECT_EQ(order[2], "unbound-control");  // status
  EXPECT_EQ(commander.calls()[1].back(), "reload");
  EXPECT_EQ(commander.calls()[2].back(), "status");
  // The candidate directory holds no leftover files.
  std::error_code ec;
  const bool empty = fs::is_empty(options.candidate_dir, ec);
  EXPECT_TRUE(empty) << ec.message();
}

TEST_F(ResolverActivatorTest, ARejectedValidationLeavesEverythingAlone) {
  FakeCommander commander;
  commander.respond("unbound-checkconf", "candidate.conf",
                    failing("error: parse error in blocks.rpz.candidate"));
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kValidate);
  EXPECT_NE(done.detail.find("parse error"), std::string::npos) << done.detail;
  EXPECT_EQ(read_file(blocks_zone()), "; previous blocks\n");
  for (const auto& program : commander.programs()) {
    EXPECT_NE(program, "unbound-control") << "nothing must be reloaded after a rejection";
  }
}

TEST_F(ResolverActivatorTest, AnExitZeroWithAReportedWarningIsARejectionToo) {
  FakeCommander commander;
  commander.respond("unbound-checkconf", "candidate.conf",
                    ok("warning: no zonefile blocks.rpz.candidate.missing"));
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kValidate);
  EXPECT_EQ(read_file(blocks_zone()), "; previous blocks\n");
}

TEST_F(ResolverActivatorTest, AFailedReloadRestoresThePreviousFiles) {
  FakeCommander commander;
  commander.respond("unbound-control", "reload", failing("reload refused"));
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kReload);
  EXPECT_NE(done.detail.find("rolled back"), std::string::npos) << done.detail;
  EXPECT_EQ(read_file(exceptions_zone()), "; previous exceptions\n");
  EXPECT_EQ(read_file(blocks_zone()), "; previous blocks\n");
  // A best-effort reload puts the previous policy back in the resolver.
  bool rollback_reload = false;
  for (const auto& call : commander.calls()) {
    if (call.back() == "reload") {
      rollback_reload = true;
    }
  }
  EXPECT_TRUE(rollback_reload);
}

TEST_F(ResolverActivatorTest, AResolverThatStopsAnsweringIsRolledBack) {
  FakeCommander commander;
  commander.respond("unbound-control", "reload", ok());
  commander.respond("unbound-control", "status", failing("connection refused"));
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kConfirm);
  EXPECT_EQ(read_file(blocks_zone()), "; previous blocks\n");
  EXPECT_NE(done.detail.find("control"), std::string::npos) << done.detail;
}

TEST_F(ResolverActivatorTest, AProbeThatStillSeesTheOldBehaviourRollsBack) {
  FakeCommander commander;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NOERROR";  // the block is not in force

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kConfirm);
  EXPECT_NE(done.detail.find("NOERROR"), std::string::npos) << done.detail;
  EXPECT_EQ(read_file(blocks_zone()), "; previous blocks\n");
}

TEST_F(ResolverActivatorTest, AServfailFromTheProbedNameIsNotAConfirmation) {
  FakeCommander commander;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "SERVFAIL";  // an upstream failure, never a block

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kConfirm);
  EXPECT_EQ(read_file(blocks_zone()), "; previous blocks\n");
}

TEST_F(ResolverActivatorTest, TheProbeRunsOverUdpAndConfirmsOverTcpAtTheEnd) {
  FakeCommander commander;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";

  const ActivationOutcome done = activate(commander, probe);

  ASSERT_TRUE(done.accepted) << done.detail;
  EXPECT_GE(probe.queries_, 2);  // UDP until confirmed, then one TCP check
}

TEST_F(ResolverActivatorTest, AConfirmedActivationWithoutAProbeNameSkipsTheProbe) {
  options.probe_blocked.clear();
  FakeCommander commander;
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe);

  ASSERT_TRUE(done.accepted) << done.detail;
  EXPECT_EQ(probe.queries_, 0);
  EXPECT_NE(done.detail.find("without a behaviour probe"), std::string::npos) << done.detail;
}

TEST_F(ResolverActivatorTest, AMissingConfTemplateIsRejectedBeforeAnythingRuns) {
  std::error_code ec;
  fs::remove(options.conf_template_path, ec);
  FakeCommander commander;
  FakeProbe probe;

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kValidate);
  EXPECT_TRUE(commander.programs().empty());
  EXPECT_EQ(read_file(blocks_zone()), "; previous blocks\n");
}

TEST_F(ResolverActivatorTest, AFailedRenameRestoresWhatTheFirstRenameAlreadyMoved) {
  // The blocks target sits in a directory that does not exist, so the second
  // rename fails after the first one succeeded.
  options.blocks_zone = (dir / "nowhere" / "blocks.rpz").string();
  FakeCommander commander;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";

  const ActivationOutcome done = activate(commander, probe);

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kRename);
  EXPECT_EQ(read_file(exceptions_zone()), "; previous exceptions\n");
}
