#include "process.hpp"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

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

namespace {

// One reader thread per output pipe: a blocking ReadFile to end of file has
// none of the PeekNamedPipe races, and both streams drain concurrently.
struct PipeReader {
  HANDLE file;
  std::string into;
};

DWORD WINAPI read_pipe(LPVOID parameter) {
  auto* reader = static_cast<PipeReader*>(parameter);
  char buffer[4096];
  DWORD read = 0;
  for (;;) {
    if (!ReadFile(reader->file, buffer, sizeof(buffer), &read, nullptr) || read == 0) {
      break;
    }
    reader->into.append(buffer, read);
  }
  return 0;
}

}  // namespace

// Quotes one argument for a CreateProcess command line when it holds spaces.
std::string quoted(const std::string& argument) {
  if (argument.find(' ') == std::string::npos) {
    return argument;
  }
  return "\"" + argument + "\"";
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
  return std::string();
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

  SECURITY_ATTRIBUTES inherit;
  inherit.nLength = sizeof(inherit);
  inherit.bInheritHandle = TRUE;
  inherit.lpSecurityDescriptor = nullptr;
  HANDLE stdout_read = nullptr;
  HANDLE stdout_write = nullptr;
  HANDLE stderr_read = nullptr;
  HANDLE stderr_write = nullptr;
  if (!CreatePipe(&stdout_read, &stdout_write, &inherit, 0) ||
      !CreatePipe(&stderr_read, &stderr_write, &inherit, 0)) {
    return {-1, spawn_failure(arguments.front(), "CreatePipe failed")};
  }
  // The parent's ends must not leak into the child.
  SetHandleInformation(stdout_write, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(stderr_write, HANDLE_FLAG_INHERIT, 0);

  STARTUPINFOA start;
  ZeroMemory(&start, sizeof(start));
  start.cb = sizeof(start);
  start.dwFlags = STARTF_USESTDHANDLES;
  start.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  start.hStdOutput = stdout_write;
  start.hStdError = stderr_write;
  PROCESS_INFORMATION process;
  ZeroMemory(&process, sizeof(process));
  const BOOL created = CreateProcessA(nullptr, command_line.data(), nullptr, nullptr, TRUE,
                                      CREATE_NO_WINDOW, nullptr, nullptr, &start, &process);
  CloseHandle(stdout_write);
  CloseHandle(stderr_write);
  if (!created) {
    CloseHandle(stdout_read);
    CloseHandle(stderr_read);
    return {-1, spawn_failure(arguments.front(),
                              "CreateProcess failed (" + std::to_string(GetLastError()) + ")")};
  }

  const auto deadline = std::chrono::steady_clock::now() + timeout;
  PipeReader stdout_reader{stdout_read, ""};
  PipeReader stderr_reader{stderr_read, ""};
  HANDLE readers[2] = {nullptr, nullptr};
  readers[0] = CreateThread(nullptr, 0, read_pipe, &stdout_reader, 0, nullptr);
  readers[1] = CreateThread(nullptr, 0, read_pipe, &stderr_reader, 0, nullptr);
  CommandResult done;

  const DWORD wait_result = WaitForSingleObject(
      process.hProcess,
      static_cast<DWORD>(std::chrono::duration_cast<std::chrono::milliseconds>(timeout).count()));
  if (wait_result == WAIT_TIMEOUT) {
    TerminateProcess(process.hProcess, 1);
    done.output += "\ncommand killed at the timeout";
  }
  // End of file on both pipes follows the process exit; the readers finish.
  WaitForMultipleObjects(2, readers, TRUE, 10000);
  CloseHandle(readers[0]);
  CloseHandle(readers[1]);

  DWORD exit_code = 1;
  GetExitCodeProcess(process.hProcess, &exit_code);
  done.exit_code = static_cast<int>(exit_code);
  CloseHandle(stdout_read);
  CloseHandle(stderr_read);
  CloseHandle(process.hProcess);
  CloseHandle(process.hThread);
  done.output += stdout_reader.into;
  if (!stdout_reader.into.empty() && !stderr_reader.into.empty()) {
    done.output += "\n";
  }
  done.output += stderr_reader.into;
  return done;
}

#else  // POSIX

namespace {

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

// Reads both pipes until end of file, appending what arrives to |out|, with one
// poll loop for the still-open descriptors. Returns false when the deadline
// passed first; the descriptors that stayed open are closed by the caller.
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
      if ((static_cast<unsigned>(entry.revents) & static_cast<unsigned>(POLLIN | POLLHUP)) == 0) {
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

}  // namespace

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

#endif  // _WIN32

SubprocessLauncher::~SubprocessLauncher() {
#ifdef _WIN32
  if (process_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(process_));
  }
  if (thread_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(thread_));
  }
#endif
}

#ifdef _WIN32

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
