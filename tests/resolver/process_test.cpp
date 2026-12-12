#include "process.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <iostream>
#include <string>
#include <vector>

using gatekeeper::CommandResult;
using gatekeeper::current_executable_path;
using gatekeeper::ProcessCommander;

namespace {

// Disabled helpers the spawned child runs on purpose: gtest keeps them out of
// the normal run, and --gtest_also_run_disabled_tests brings them back for the
// child process only.
class ProcessMainHelper : public ::testing::Test {};

TEST_F(ProcessMainHelper, DISABLED_WritesToStdoutAndStderr) {
  std::cout << "gatekeeper process echo stdout" << std::endl;
  std::cerr << "gatekeeper process echo stderr" << std::endl;
}

TEST_F(ProcessMainHelper, DISABLED_FailsOnPurpose) { EXPECT_EQ(1, 2); }

std::vector<std::string> self_arguments(const std::string& filter,
                                        const std::vector<std::string>& extra = {}) {
  std::vector<std::string> all{current_executable_path(), "--gtest_filter=" + filter,
                               "--gtest_brief=1"};
  all.insert(all.end(), extra.begin(), extra.end());
  return all;
}

}  // namespace

TEST(ProcessCommanderTest, CapturesOutputAndExitZeroOfTheTestBinaryItself) {
  ProcessCommander commander;
  const CommandResult done =
      commander.run(self_arguments("ProcessMainHelper.DISABLED_WritesToStdoutAndStderr",
                                   {"--gtest_also_run_disabled_tests"}),
                    std::chrono::seconds(30));
  EXPECT_EQ(done.exit_code, 0);
  EXPECT_NE(done.output.find("gatekeeper process echo stdout"), std::string::npos) << done.output;
  EXPECT_NE(done.output.find("gatekeeper process echo stderr"), std::string::npos) << done.output;
}

TEST(ProcessCommanderTest, ReportsANonzeroExitOfTheChild) {
  ProcessCommander commander;
  const CommandResult done =
      commander.run(self_arguments("ProcessMainHelper.DISABLED_FailsOnPurpose",
                                   {"--gtest_also_run_disabled_tests"}),
                    std::chrono::seconds(30));
  EXPECT_NE(done.exit_code, 0);
  EXPECT_FALSE(done.output.empty());
}

TEST(ProcessCommanderTest, ReportsWhenTheProgramCannotStartInsteadOfStayingSilent) {
  ProcessCommander commander;
  // POSIX reports the failed exec as exit 127 with a message, Windows cannot
  // create the process at all. Either way the caller must see a failure.
  const CommandResult done =
      commander.run({"/no/such/directory/tool", "--version"}, std::chrono::seconds(10));
  EXPECT_NE(done.exit_code, 0);
  EXPECT_FALSE(done.output.empty()) << "a program that cannot start must say so";
}
