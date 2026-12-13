#ifndef GATEKEEPER_PROCESS_HPP
#define GATEKEEPER_PROCESS_HPP

#include <chrono>
#include <string>
#include <vector>

namespace gatekeeper {

// One finished external command. |output| holds standard output and standard
// error, interleaved. |exit_code| is -1 and |output| explains why when the
// program could not be started at all.
struct CommandResult {
  int exit_code = -1;
  std::string output;
};

// Runs external commands to completion. Implementations own the process
// plumbing; the production one is ProcessCommander, and tests substitute fakes
// so the activation logic stays verifiable without the resolver installed.
class Commander {
 public:
  virtual ~Commander() = default;
  virtual CommandResult run(const std::vector<std::string>& arguments,
                            std::chrono::milliseconds timeout) = 0;
};

// Runs commands as child processes and captures both output streams. A command
// that runs past |timeout| is killed and reported with its output so far.
class ProcessCommander : public Commander {
 public:
  CommandResult run(const std::vector<std::string>& arguments,
                    std::chrono::milliseconds timeout) override;
};

// Starts long-running processes and does not wait for them: unbound daemonizes
// itself on POSIX, and on Windows the console process keeps running. Tests
// substitute fakes.
class ProcessLauncher {
 public:
  virtual ~ProcessLauncher() = default;
  // False when the program could not be started at all.
  virtual bool launch(const std::vector<std::string>& arguments) = 0;
};

// Spawns real processes. The short-lived direct child is reaped on POSIX; the
// process handle of a relaunch closes the previous one on Windows.
class SubprocessLauncher : public ProcessLauncher {
 public:
  ~SubprocessLauncher() override;
  bool launch(const std::vector<std::string>& arguments) override;

 private:
#ifdef _WIN32
  void* process_ = nullptr;  // HANDLE, kept until the next launch
  void* thread_ = nullptr;
#endif
};

// The absolute path of the running executable, for tests that spawn it again.
std::string current_executable_path();

}  // namespace gatekeeper

#endif
