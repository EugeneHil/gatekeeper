#include "resolver_manager.hpp"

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
using gatekeeper::ActivationOutcome;
using gatekeeper::ActivationStep;
using gatekeeper::ActivatorOptions;
using gatekeeper::Commander;
using gatekeeper::CommandResult;
using gatekeeper::DnsAnswer;
using gatekeeper::Policy;
using gatekeeper::ProcessLauncher;
using gatekeeper::ResolverManager;
using gatekeeper::ResolverProbe;
using gatekeeper::ResolverState;

namespace {

CommandResult ok(const std::string& output = "") { return {0, output}; }

CommandResult failing(const std::string& output) { return {1, output}; }

class FakeCommander : public Commander {
 public:
  CommandResult run(const std::vector<std::string>& arguments, std::chrono::milliseconds) override {
    calls_.emplace_back(fs::path(arguments.front()).filename().string(),
                        fs::path(arguments.back()).filename().string());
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
  // The first |times| calls to program:last_argument answer |result|.
  void fail_first(const std::string& program, const std::string& last_argument,
                  CommandResult result, int times) {
    std::deque<CommandResult>& queue = queued_[program + ":" + last_argument];
    for (int i = 0; i < times; ++i) {
      queue.push_back(result);
    }
  }
  void respond(const std::string& program, const std::string& last_argument, CommandResult result) {
    responses_[program + ":" + last_argument] = std::move(result);
  }
  int count(const std::string& program, const std::string& last_argument) const {
    int seen = 0;
    for (const auto& call : calls_) {
      if (call.first == program && call.second == last_argument) {
        ++seen;
      }
    }
    return seen;
  }

 private:
  std::map<std::string, CommandResult> responses_;
  std::map<std::string, std::deque<CommandResult>> queued_;
  std::vector<std::pair<std::string, std::string>> calls_;
};

class FakeLauncher : public ProcessLauncher {
 public:
  bool launch(const std::vector<std::string>& arguments) override {
    ++launches_;
    last_arguments_ = arguments;
    return succeed_;
  }
  int launches_ = 0;
  bool succeed_ = true;
  std::vector<std::string> last_arguments_;
};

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

std::shared_ptr<const Policy> block_policy() {
  std::string error;
  auto policy = Policy::from_json(
      R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})", error);
  EXPECT_NE(policy, nullptr) << error;
  return policy;
}

const char* kTemplate = "blocks: {{blocks_zone}}\nexceptions: {{exceptions_zone}}\n";

}  // namespace

class ResolverManagerTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() /
          ("gatekeeper-manager-test-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(dir / "state", ec);
    ASSERT_FALSE(ec) << ec.message();
    write_file(dir / "unbound.conf.in", kTemplate);
    write_file(dir / "state" / "exceptions.rpz", "; active exceptions\n");
    write_file(dir / "state" / "blocks.rpz", "; active blocks\n");

    options.unbound = (dir / "unbound").string();
    options.checkconf = (dir / "unbound-checkconf").string();
    options.control = (dir / "unbound-control").string();
    options.resolver_conf = (dir / "unbound.conf").string();
    options.conf_template_path = (dir / "unbound.conf.in").string();
    options.exceptions_zone = (dir / "state" / "exceptions.rpz").string();
    options.blocks_zone = (dir / "state" / "blocks.rpz").string();
    options.candidate_dir = (dir / "candidates").string();
    options.confirm_timeout = std::chrono::milliseconds(300);
    options.probe_host = "127.0.0.1";
    options.probe_port = 5302;
    options.probe_blocked = "example.test";
  }
  ResolverManager make(FakeCommander& commander, FakeLauncher& launcher, FakeProbe& probe) {
    return ResolverManager(options, commander, launcher, probe);
  }
  fs::path dir;
  ActivatorOptions options;
};

TEST_F(ResolverManagerTest, StartLaunchesTheResolverAndReportsRunning) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  ResolverManager manager = make(commander, launcher, probe);

  EXPECT_EQ(manager.state(), ResolverState::kStopped);
  ASSERT_TRUE(manager.start());
  EXPECT_EQ(manager.state(), ResolverState::kRunning);
  EXPECT_EQ(launcher.launches_, 1);
  const std::vector<std::string>& arguments = launcher.last_arguments_;
  ASSERT_EQ(arguments.size(), 3U);
  EXPECT_EQ(arguments[0], options.unbound);
  EXPECT_EQ(arguments[1], "-c");
  EXPECT_EQ(arguments[2], options.resolver_conf);
  EXPECT_TRUE(manager.last_error().empty());
}

TEST_F(ResolverManagerTest, AStartThatCannotLaunchReportsFailed) {
  FakeCommander commander;
  FakeLauncher launcher;
  launcher.succeed_ = false;
  FakeProbe probe;
  ResolverManager manager = make(commander, launcher, probe);

  EXPECT_FALSE(manager.start());
  EXPECT_EQ(manager.state(), ResolverState::kFailed);
  EXPECT_FALSE(manager.last_error().empty());
}

TEST_F(ResolverManagerTest, AResolverThatNeverAnswersItsControlChannelFailsToStart) {
  FakeCommander commander;
  commander.respond("unbound-control", "status", failing("connection refused"));
  FakeLauncher launcher;
  FakeProbe probe;
  ResolverManager manager = make(commander, launcher, probe);

  EXPECT_FALSE(manager.start());
  EXPECT_EQ(manager.state(), ResolverState::kFailed);
  EXPECT_NE(manager.last_error().find("control"), std::string::npos) << manager.last_error();
}

TEST_F(ResolverManagerTest, EnsureRunningStartsAResolverThatIsNotThere) {
  FakeCommander commander;
  commander.fail_first("unbound-control", "status", failing("connection refused"), 1);
  FakeLauncher launcher;
  FakeProbe probe;
  ResolverManager manager = make(commander, launcher, probe);

  ASSERT_TRUE(manager.ensure_running());
  EXPECT_EQ(manager.state(), ResolverState::kRunning);
  EXPECT_EQ(launcher.launches_, 1);
}

TEST_F(ResolverManagerTest, EnsureRunningDoesNotLaunchAgainWhileTheResolverAnswers) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  ResolverManager manager = make(commander, launcher, probe);
  ASSERT_TRUE(manager.start());

  ASSERT_TRUE(manager.ensure_running());
  EXPECT_EQ(launcher.launches_, 1);
}

TEST_F(ResolverManagerTest, ActivateBringsADeadResolverBackBeforeItValidates) {
  FakeCommander commander;
  commander.fail_first("unbound-control", "status", failing("connection refused"), 1);
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  ResolverManager manager = make(commander, launcher, probe);

  const ActivationOutcome done = manager.activate(block_policy());

  ASSERT_TRUE(done.accepted) << done.detail;
  EXPECT_EQ(manager.state(), ResolverState::kRunning);
  EXPECT_EQ(launcher.launches_, 1);  // recovery, once, before validation
  EXPECT_NE(read_file(dir / "state" / "blocks.rpz").find("( 1 "), std::string::npos)
      << read_file(dir / "state" / "blocks.rpz");
}

TEST_F(ResolverManagerTest, ActivateFailsWithoutValidatingWhenTheResolverCannotStart) {
  FakeCommander commander;
  commander.fail_first("unbound-control", "status", failing("connection refused"), 1);
  FakeLauncher launcher;
  launcher.succeed_ = false;
  FakeProbe probe;
  ResolverManager manager = make(commander, launcher, probe);

  const ActivationOutcome done = manager.activate(block_policy());

  EXPECT_FALSE(done.accepted);
  EXPECT_EQ(done.failed_at, ActivationStep::kStart);
  EXPECT_EQ(commander.count("unbound-checkconf", "candidate.conf"), 0);
  EXPECT_EQ(manager.state(), ResolverState::kFailed);
}

TEST_F(ResolverManagerTest, EveryActivationRendersTheNextSerial) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  probe.answer_.answered = true;
  probe.answer_.rcode = "NXDOMAIN";
  ResolverManager manager = make(commander, launcher, probe);

  ASSERT_TRUE(manager.activate(block_policy()).accepted);
  ASSERT_TRUE(manager.activate(block_policy()).accepted);
  EXPECT_NE(read_file(dir / "state" / "blocks.rpz").find("( 2 "), std::string::npos)
      << read_file(dir / "state" / "blocks.rpz");
}

TEST_F(ResolverManagerTest, StopGoesThroughTheControlChannelAndReportsStopped) {
  FakeCommander commander;
  FakeLauncher launcher;
  FakeProbe probe;
  ResolverManager manager = make(commander, launcher, probe);
  ASSERT_TRUE(manager.start());

  ASSERT_TRUE(manager.stop());
  EXPECT_EQ(manager.state(), ResolverState::kStopped);
  EXPECT_EQ(commander.count("unbound-control", "stop"), 1);
}
