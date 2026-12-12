#include "process.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <poll.h>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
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
  CommandResult done;
  HANDLE handles[2] = {stdout_read, stderr_read};
  bool stdout_open = true;
  bool stderr_open = true;
  char buffer[4096];
  while ((stdout_open || stderr_open)) {
    for (HANDLE handle : handles) {
      bool& open = handle == stdout_read ? stdout_open : stderr_open;
      DWORD available = 0;
      if (!open || !PeekNamedPipe(handle, nullptr, 0, nullptr, &available, nullptr)) {
        open = false;
        continue;
      }
      while (available > 0) {
        DWORD read = 0;
        if (!ReadFile(handle, buffer, sizeof(buffer), &read, nullptr) || read == 0) {
          open = false;
          break;
        }
        done.output.append(buffer, read);
        available -= read;
      }
    }
    if ((!stdout_open && !stderr_open)) {
      break;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      TerminateProcess(process.hProcess, 1);
      done.output += "\ncommand killed at the timeout";
      stdout_open = stderr_open = false;
      break;
    }
    Sleep(10);
  }

  WaitForSingleObject(process.hProcess, 5000);
  DWORD exit_code = 1;
  GetExitCodeProcess(process.hProcess, &exit_code);
  done.exit_code = static_cast<int>(exit_code);
  CloseHandle(stdout_read);
  CloseHandle(stderr_read);
  CloseHandle(process.hProcess);
  CloseHandle(process.hThread);
  return done;
}

#else  // POSIX

CommandResult ProcessCommander::run(const std::vector<std::string>& arguments,
                                    std::chrono::milliseconds timeout) {
  if (arguments.empty()) {
    return {-1, "no program given"};
  }
  int stdout_pipe[2];
  int stderr_pipe[2];
  if (pipe(stdout_pipe) != 0 || pipe(stderr_pipe) != 0) {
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
    dup2(stdout_pipe[1], STDOUT_FILENO);
    dup2(stderr_pipe[1], STDERR_FILENO);
    close(stdout_pipe[0]);
    close(stdout_pipe[1]);
    close(stderr_pipe[0]);
    close(stderr_pipe[1]);
    execvp(argv[0], argv.data());
    std::fprintf(stderr, "exec failed: %s\n", std::strerror(errno));
    _exit(127);
  }
  close(stdout_pipe[1]);
  close(stderr_pipe[1]);

  const auto deadline = std::chrono::steady_clock::now() + timeout;
  CommandResult done;
  int fds[2] = {stdout_pipe[0], stderr_pipe[0]};
  bool stdout_open = true;
  bool stderr_open = true;
  char buffer[4096];
  bool timed_out = false;
  while (stdout_open || stderr_open) {
    pollfd watched[2];
    nfds_t count = 0;
    int index_of[2] = {-1, -1};
    for (int i = 0; i < 2; ++i) {
      const bool open = i == 0 ? stdout_open : stderr_open;
      if (!open) {
        continue;
      }
      watched[count].fd = fds[i];
      watched[count].events = POLLIN;
      index_of[count] = i;
      ++count;
    }
    if (count == 0) {
      break;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      timed_out = true;
      break;
    }
    const int remaining = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    const int ready = poll(watched, count, remaining);
    if (ready < 0) {
      continue;
    }
    for (nfds_t i = 0; i < count; ++i) {
      if ((watched[i].revents & (POLLIN | POLLHUP)) == 0) {
        continue;
      }
      const ssize_t read_bytes = ::read(watched[i].fd, buffer, sizeof(buffer));
      if (read_bytes <= 0) {
        if (index_of[i] == 0) {
          stdout_open = false;
        } else {
          stderr_open = false;
        }
      } else {
        done.output.append(buffer, static_cast<std::size_t>(read_bytes));
      }
    }
  }

  if (timed_out) {
    kill(child, SIGKILL);
    done.output += "\ncommand killed at the timeout";
  }
  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
  }
  close(stdout_pipe[0]);
  close(stderr_pipe[0]);
  if (WIFEXITED(status)) {
    done.exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    done.exit_code = 128 + WTERMSIG(status);
  }
  return done;
}

#endif  // _WIN32

}  // namespace gatekeeper
