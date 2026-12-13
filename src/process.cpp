#include "process.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

#include <csignal>
#endif

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace gatekeeper {
namespace {

std::string spawn_failure(const std::string& program, const std::string& reason) {
  return "cannot start " + program + ": " + reason;
}

#ifdef _WIN32

// Quotes one argument for a CreateProcess command line when it holds spaces.
std::string quoted(const std::string& argument) {
  if (argument.find(' ') == std::string::npos) {
    return argument;
  }
  return "\"" + argument + "\"";
}

// A unique path in the temporary directory, for one child's output.
std::string temp_file_path(const std::string& tag) {
  char directory[MAX_PATH];
  const DWORD length = GetTempPathA(MAX_PATH, directory);
  const auto ticks =
      static_cast<unsigned long long>(std::chrono::steady_clock::now().time_since_epoch().count());
  static std::atomic<unsigned long long> counter{0};
  return length > 0 && length < MAX_PATH
             ? std::string(directory) + "gatekeeper-" + tag + "-" + std::to_string(ticks) + "-" +
                   std::to_string(counter.fetch_add(1)) + ".tmp"
             : std::string();
}

std::string read_file(const std::string& path) {
  HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return std::string();
  }
  std::string content;
  char buffer[4096];
  DWORD read = 0;
  for (;;) {
    if (!ReadFile(file, buffer, sizeof(buffer), &read, nullptr) || read == 0) {
      break;
    }
    content.append(buffer, read);
  }
  CloseHandle(file);
  return content;
}

#else  // POSIX

constexpr int kWriteEnd = 1;

std::array<int, 2> make_pipe() {
  std::array<int, 2> fds{-1, -1};
  if (::pipe(fds.data()) != 0) {
    fds = {-1, -1};
  }
  return fds;
}

// Replaces the process image with the program. Only returns when the program
// could not be started; the parent then reads exit status 127.
void exec_child(const std::vector<char*>& argv, const std::array<int, 2>& stdout_pipe,
                const std::array<int, 2>& stderr_pipe) {
  dup2(stdout_pipe[kWriteEnd], STDOUT_FILENO);
  dup2(stderr_pipe[kWriteEnd], STDERR_FILENO);
  for (int fd : {stdout_pipe[0], stdout_pipe[1], stderr_pipe[0], stderr_pipe[1]}) {
    close(fd);
  }
  execvp(argv[0], argv.data());
  std::fprintf(stderr, "exec failed: %s\n", std::strerror(errno));
}

// Reads both pipes until end of file, appending what arrives to |out|, with
// one poll loop for the still-open descriptors. Returns false when the
// deadline passed first; the descriptors that stayed open are closed by the
// caller.
bool drain_pipes(std::array<int, 2>& fds, std::string& out,
                 std::chrono::steady_clock::time_point deadline) {
  std::array<char, 4096> buffer;
  bool stdout_open = fds[0] >= 0;
  bool stderr_open = fds[1] >= 0;
  while (stdout_open || stderr_open) {
    std::vector<pollfd> watched;
    for (int fd : fds) {
      if (fd >= 0) {
        watched.push_back({fd, POLLIN, 0});
      }
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      return false;
    }
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
    const int ready = poll(watched.data(), static_cast<nfds_t>(watched.size()),
                           static_cast<int>(remaining.count()));
    if (ready < 0) {
      continue;
    }
    for (const pollfd& entry : watched) {
      if ((static_cast<unsigned>(entry.revents) & static_cast<unsigned>(POLLIN | POLLHUP)) == 0U) {
        continue;
      }
      const ssize_t bytes = ::read(entry.fd, buffer.data(), buffer.size());
      const bool side = entry.fd == fds[0];
      if (bytes <= 0) {
        close(entry.fd);
        if (side) {
          fds[0] = -1;
          stdout_open = false;
        } else {
          fds[1] = -1;
          stderr_open = false;
        }
      } else {
        out.append(buffer.data(), static_cast<std::size_t>(bytes));
      }
    }
  }
  return true;
}

int collect_child(pid_t child, bool timed_out, std::string& out) {
  if (timed_out) {
    kill(child, SIGKILL);
    out += "\ncommand killed at the timeout";
  }
  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
  }
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  if (WIFSIGNALED(status)) {
    return 128 + WTERMSIG(status);
  }
  return -1;
}

#endif  // _WIN32

}  // namespace

std::string current_executable_path() {
#ifdef _WIN32
  char path[MAX_PATH];
  const DWORD length = GetModuleFileNameA(nullptr, path, MAX_PATH);
  return length > 0 && length < MAX_PATH ? std::string(path) : std::string();
#elif defined(__APPLE__)
  std::uint32_t size = 0;
  _NSGetExecutablePath(nullptr, &size);
  std::string path(size, '\0');
  if (_NSGetExecutablePath(path.data(), &size) != 0) {
    return {};
  }
  path.resize(std::strlen(path.c_str()));
  return path;
#elif defined(__linux__)
  char buffer[4096];
  const ssize_t length = readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
  return length > 0 ? std::string(buffer, static_cast<std::size_t>(length)) : std::string();
#else
  return {};
#endif
}

#ifdef _WIN32

CommandResult ProcessCommander::run(const std::vector<std::string>& arguments,
                                    std::chrono::milliseconds timeout) {
  if (arguments.empty()) {
    return {-1, "no program given"};
  }
  std::string command_line;
  for (const std::string& argument : arguments) {
    if (!command_line.empty()) {
      command_line += ' ';
    }
    command_line += quoted(argument);
  }
  const std::string stdout_path = temp_file_path("stdout");
  const std::string stderr_path = temp_file_path("stderr");
  if (stdout_path.empty() || stderr_path.empty()) {
    return {-1, spawn_failure(arguments.front(), "GetTempPath failed")};
  }

  SECURITY_ATTRIBUTES inherit;
  inherit.nLength = sizeof(inherit);
  inherit.bInheritHandle = TRUE;
  inherit.lpSecurityDescriptor = nullptr;
  // The child writes into temporary files: a pipe capture has to fight handle
  // inheritance and closing races, files only have to outlive the child.
  HANDLE stdout_file = CreateFileA(stdout_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &inherit,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
  HANDLE stderr_file = CreateFileA(stderr_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &inherit,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
  if (stdout_file == INVALID_HANDLE_VALUE || stderr_file == INVALID_HANDLE_VALUE) {
    if (stdout_file != INVALID_HANDLE_VALUE) {
      CloseHandle(stdout_file);
    }
    if (stderr_file != INVALID_HANDLE_VALUE) {
      CloseHandle(stderr_file);
    }
    return {-1, spawn_failure(arguments.front(), "cannot create the output files")};
  }

  STARTUPINFOA start;
  ZeroMemory(&start, sizeof(start));
  start.cb = sizeof(start);
  start.dwFlags = STARTF_USESTDHANDLES;
  start.hStdInput = nullptr;
  start.hStdOutput = stdout_file;
  start.hStdError = stderr_file;
  PROCESS_INFORMATION process;
  ZeroMemory(&process, sizeof(process));
  const BOOL created = CreateProcessA(nullptr, command_line.data(), nullptr, nullptr, TRUE,
                                      CREATE_NO_WINDOW, nullptr, nullptr, &start, &process);
  CloseHandle(stdout_file);
  CloseHandle(stderr_file);
  if (!created) {
    DeleteFileA(stdout_path.c_str());
    DeleteFileA(stderr_path.c_str());
    return {-1, spawn_failure(arguments.front(),
                              "CreateProcess failed (" + std::to_string(GetLastError()) + ")")};
  }

  const DWORD wait_result = WaitForSingleObject(
      process.hProcess,
      static_cast<DWORD>(std::chrono::duration_cast<std::chrono::milliseconds>(timeout).count()));
  if (wait_result == WAIT_TIMEOUT) {
    TerminateProcess(process.hProcess, 1);
  }

  CommandResult done;
  DWORD exit_code = 1;
  GetExitCodeProcess(process.hProcess, &exit_code);
  done.exit_code = static_cast<int>(exit_code);
  done.output = read_file(stdout_path);
  const std::string errors = read_file(stderr_path);
  if (!errors.empty()) {
    if (!done.output.empty()) {
      done.output += "\n";
    }
    done.output += errors;
  }
  if (wait_result == WAIT_TIMEOUT) {
    done.output += "\ncommand killed at the timeout";
  }
  CloseHandle(process.hProcess);
  CloseHandle(process.hThread);
  DeleteFileA(stdout_path.c_str());
  DeleteFileA(stderr_path.c_str());
  return done;
}

SubprocessLauncher::~SubprocessLauncher() {
  if (process_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(process_));
  }
  if (thread_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(thread_));
  }
}

bool SubprocessLauncher::launch(const std::vector<std::string>& arguments) {
  if (arguments.empty()) {
    return false;
  }
  if (process_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(process_));
    CloseHandle(static_cast<HANDLE>(thread_));
    process_ = nullptr;
    thread_ = nullptr;
  }
  std::string command_line;
  for (const std::string& argument : arguments) {
    if (!command_line.empty()) {
      command_line += ' ';
    }
    command_line += quoted(argument);
  }
  STARTUPINFOA start;
  ZeroMemory(&start, sizeof(start));
  start.cb = sizeof(start);
  PROCESS_INFORMATION process;
  ZeroMemory(&process, sizeof(process));
  const BOOL created = CreateProcessA(nullptr, command_line.data(), nullptr, nullptr, FALSE, 0,
                                      nullptr, nullptr, &start, &process);
  if (!created) {
    return false;
  }
  process_ = process.hProcess;
  thread_ = process.hThread;
  return true;
}

#else  // POSIX

CommandResult ProcessCommander::run(const std::vector<std::string>& arguments,
                                    std::chrono::milliseconds timeout) {
  if (arguments.empty()) {
    return {-1, "no program given"};
  }
  std::array<int, 2> stdout_pipe = make_pipe();
  std::array<int, 2> stderr_pipe = make_pipe();
  if (stdout_pipe[0] < 0 || stderr_pipe[0] < 0) {
    return {-1, spawn_failure(arguments.front(), "pipe failed")};
  }

  std::vector<char*> argv;
  argv.reserve(arguments.size() + 1);
  for (const std::string& argument : arguments) {
    argv.push_back(const_cast<char*>(argument.c_str()));
  }
  argv.push_back(nullptr);

  const pid_t child = fork();
  if (child < 0) {
    return {-1, spawn_failure(arguments.front(), "fork failed")};
  }
  if (child == 0) {
    exec_child(argv, stdout_pipe, stderr_pipe);
    _exit(127);
  }
  close(stdout_pipe[kWriteEnd]);
  close(stderr_pipe[kWriteEnd]);

  const auto deadline = std::chrono::steady_clock::now() + timeout;
  std::array<int, 2> read_ends = {stdout_pipe[0], stderr_pipe[0]};
  CommandResult done;
  const bool drained = drain_pipes(read_ends, done.output, deadline);
  for (int fd : read_ends) {
    if (fd >= 0) {
      close(fd);
    }
  }
  done.exit_code = collect_child(child, !drained, done.output);
  return done;
}

SubprocessLauncher::~SubprocessLauncher() = default;

bool SubprocessLauncher::launch(const std::vector<std::string>& arguments) {
  if (arguments.empty()) {
    return false;
  }
  std::vector<char*> argv;
  argv.reserve(arguments.size() + 1);
  for (const std::string& argument : arguments) {
    argv.push_back(const_cast<char*>(argument.c_str()));
  }
  argv.push_back(nullptr);
  const pid_t child = fork();
  if (child < 0) {
    return false;
  }
  if (child == 0) {
    execvp(argv[0], argv.data());
    _exit(127);
  }
  // The direct child of a daemonizing program exits at once; one waiting
  // thread per launch keeps it from becoming a zombie.
  std::thread(static_cast<void (*)(pid_t)>([](pid_t pid) {
                int status = 0;
                while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
                }
              }),
              child)
      .detach();
  return true;
}

#endif  // _WIN32

}  // namespace gatekeeper
