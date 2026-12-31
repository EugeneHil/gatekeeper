#include "panel_server.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>

#include "audit_log.hpp"
#include "fs_util.hpp"
#include "peer_views.hpp"
#include "policy.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#endif

namespace fs = std::filesystem;
using nlohmann::json;

#ifdef _WIN32
// The Windows SDK names the same API WSAPoll with a ULONG count.
using nfds_t = ULONG;
// Winsock spells poll WSAPoll; the arguments and the result mean the same.
int poll_sockets(pollfd* fds, nfds_t count, int timeout_ms) {
  return WSAPoll(fds, count, timeout_ms);
}
#else
int poll_sockets(pollfd* fds, ::nfds_t count, int timeout_ms) {
  return ::poll(fds, count, timeout_ms);
}
#endif

namespace gatekeeper {
namespace {

#ifdef _WIN32
using SocketFd = SOCKET;
constexpr SocketFd kInvalidFd = INVALID_SOCKET;
void close_fd(SocketFd fd) { closesocket(fd); }
#else
using SocketFd = int;
constexpr SocketFd kInvalidFd = -1;
void close_fd(SocketFd fd) { close(fd); }
#endif

// One panel connection costs ten seconds: a client that stalls past its
// deadline is dropped, not waited on.
constexpr std::chrono::seconds kConnectionBudget{10};
// The head alone is bounded; beyond it the request is refused before any
// body byte is buffered.
constexpr std::size_t kMaxHeadBytes = 40960;
constexpr std::size_t kMaxBodyBytes = 262144;  // the HTTP subset's bound
constexpr std::size_t kMaxConnections = 8;
constexpr int kPollTimeoutMs = 200;
constexpr std::size_t kLoginTokenSeconds = 300;  // the pre-session token's life
constexpr std::size_t kAuditTailEntries = 50;
constexpr std::size_t kAuditTailBytes = 65536;
constexpr std::size_t kMaxFormFields = 64;
constexpr std::size_t kMaxFormFieldBytes = 4096;

// RAII for the Windows socket library; nothing on POSIX.
struct SocketLibrary {
  SocketLibrary() {
#ifdef _WIN32
    WSADATA data{};
    started_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
#else
    started_ = true;
#endif
  }
  ~SocketLibrary() {
#ifdef _WIN32
    if (started_) {
      WSACleanup();
    }
#endif
  }
  [[nodiscard]] bool ok() const { return started_; }

 private:
  bool started_ = false;
};

void set_non_blocking(SocketFd fd) {
#ifdef _WIN32
  u_long mode = 1;
  ioctlsocket(fd, FIONBIO, &mode);
#else
  const int flags = fcntl(fd, F_GETFL, 0);
  const auto open_flags = static_cast<unsigned int>(flags) | static_cast<unsigned int>(O_NONBLOCK);
  fcntl(fd, F_SETFL, static_cast<int>(open_flags));
#endif
}

[[nodiscard]] std::string errno_message() {
#ifdef _WIN32
  // Winsock errors live in WSAGetLastError, not errno; the code is the
  // honest message without a FormatMessage dependency here.
  return "winsock error " + std::to_string(static_cast<unsigned long>(WSAGetLastError()));
#else
  return std::strerror(errno);
#endif
}

[[nodiscard]] unsigned int hex_nibble(char c) {
  if (c >= '0' && c <= '9') {
    return static_cast<unsigned int>(c - '0');
  }
  if (c >= 'a' && c <= 'f') {
    return static_cast<unsigned int>(c - 'a' + 10);
  }
  if (c >= 'A' && c <= 'F') {
    return static_cast<unsigned int>(c - 'A' + 10);
  }
  return 16U;  // not a nibble
}

// Decodes one application/x-www-form-urlencoded component: '+' becomes a
// space and %XX becomes the byte it names. A truncated escape stays literal.
[[nodiscard]] std::string url_decode(const std::string& text) {
  std::string decoded;
  decoded.reserve(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '+') {
      decoded.push_back(' ');
    } else if (text[i] == '%' && i + 2 < text.size()) {
      const unsigned int high = hex_nibble(text[i + 1]);
      const unsigned int low = hex_nibble(text[i + 2]);
      if (high < 16U && low < 16U) {
        decoded.push_back(static_cast<char>((high * 16U) + low));
        i += 2;
      } else {
        decoded.push_back(text[i]);
      }
    } else {
      decoded.push_back(text[i]);
    }
  }
  return decoded;
}

[[nodiscard]] std::string html_escape(const std::string& text) {
  std::string escaped;
  escaped.reserve(text.size());
  for (const char c : text) {
    switch (c) {
      case '&':
        escaped += "&amp;";
        break;
      case '<':
        escaped += "&lt;";
        break;
      case '>':
        escaped += "&gt;";
        break;
      case '"':
        escaped += "&quot;";
        break;
      default:
        escaped.push_back(c);
    }
  }
  return escaped;
}

// Parses the form body; a malformed field stops the parse and the caller
// treats the body as unusable.
[[nodiscard]] std::vector<std::pair<std::string, std::string>> parse_form(const std::string& body,
                                                                          bool& ok) {
  std::vector<std::pair<std::string, std::string>> fields;
  ok = true;
  std::size_t start = 0;
  while (start <= body.size()) {
    const std::size_t ampersand = body.find('&', start);
    const std::string part =
        body.substr(start, ampersand == std::string::npos ? std::string::npos : ampersand - start);
    if (!part.empty()) {
      if (part.size() > kMaxFormFieldBytes) {
        ok = false;
        return fields;
      }
      const std::size_t equals = part.find('=');
      if (equals == std::string::npos) {
        ok = false;
        return fields;
      }
      fields.emplace_back(url_decode(part.substr(0, equals)), url_decode(part.substr(equals + 1)));
      if (fields.size() > kMaxFormFields) {
        ok = false;
        return fields;
      }
    }
    if (ampersand == std::string::npos) {
      break;
    }
    start = ampersand + 1;
  }
  return fields;
}

// The reason phrase of the statuses the panel answers with.
const char* reason_for(int status) {
  switch (status) {
    case 200:
      return "OK";
    case 303:
      return "See Other";
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 405:
      return "Method Not Allowed";
    case 409:
      return "Conflict";
    case 413:
      return "Payload Too Large";
    default:
      return "Internal Server Error";
  }
}

// One HTML page the panel renders: the status, the title, the page's own
// markup and the CSRF token for the chrome's sign-out form.
struct PanelPage {
  int status = 200;
  std::string title;
  std::string body_html;
  std::string csrf_token;
};

HttpResponse simple_page(const PanelPage& page) {
  std::string chrome = R"html(<p><a href="/status">status</a> <a href="/policy">policy</a> )html"
                       R"html(<a href="/peers">peers</a> <a href="/counters">counters</a> )html"
                       R"html(<a href="/audit">audit</a>)html";
  if (!page.csrf_token.empty()) {
    chrome += R"html( <form method="post" action="/logout" style="display:inline">)html"
              R"html(<input type="hidden" name="csrf" value=")html" +
              html_escape(page.csrf_token) +
              R"html("><input type="submit" value="Sign out"></form>)html";
  }
  chrome += R"html(</p>)html";
  HttpResponse response;
  response.status = page.status;
  response.reason = reason_for(page.status);
  response.content_type = "text/html";
  response.body =
      R"html(<!doctype html><html><head><meta charset="utf-8"><title>Gatekeeper - )html" +
      page.title + R"html(</title></head><body><h1>)html" + page.title + R"html(</h1>)html" +
      page.body_html + chrome + R"html(</body></html>)html";
  return response;
}

HttpResponse json_response(int status, const std::string& reason, const std::string& body) {
  HttpResponse response;
  response.status = status;
  response.reason = reason;
  response.content_type = "application/json";
  response.body = body;
  return response;
}

HttpResponse redirect_to(const std::string& target) {
  HttpResponse response;
  response.status = 303;
  response.reason = reason_for(303);
  response.content_type = "text/html";
  response.body = "";
  response.headers.emplace_back("Location", target);
  return response;
}

// Reads the last |kAuditTailEntries| lines of the audit file without holding
// more than |kAuditTailBytes| in memory. Unreadable is an empty tail, not a
// failure: the trail never stops the panel.
[[nodiscard]] std::vector<std::string> audit_tail(const std::string& path) {
  std::error_code ec;
  const std::uintmax_t size = fs::file_size(path, ec);
  if (ec || size == 0) {
    return {};
  }
  const std::uintmax_t start = size > kAuditTailBytes ? size - kAuditTailBytes : 0;
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return {};
  }
  in.seekg(static_cast<std::streamoff>(start));
  std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  if (start > 0) {
    // Drop the partial first line.
    const std::size_t first_line = content.find('\n');
    if (first_line != std::string::npos) {
      content.erase(0, first_line + 1);
    } else {
      content.clear();
    }
  }
  std::vector<std::string> lines;
  std::size_t position = 0;
  while (position < content.size() && lines.size() < kAuditTailEntries) {
    const std::size_t end = content.find('\n', position);
    std::string line =
        content.substr(position, end == std::string::npos ? std::string::npos : end - position);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
      line.pop_back();
    }
    if (!line.empty()) {
      lines.push_back(std::move(line));
    }
    if (end == std::string::npos) {
      break;
    }
    position = end + 1;
  }
  return lines;
}

// What the head of a request announces while only part of it has arrived.
struct HeadPeek {
  bool complete = false;     // the head's terminator arrived
  bool malformed = false;    // the head cannot be trusted at all
  bool too_large = false;    // an announced body beyond the bound
  bool length_seen = false;  // a Content-Length header was present
  std::size_t content_length = 0;
};

// Reads the content length out of the head. The panel refuses a body beyond
// the bound before buffering any body byte.
[[nodiscard]] HeadPeek peek_head(const std::string& input) {
  HeadPeek peek;
  const std::size_t head_end = input.find("\r\n\r\n");
  peek.complete = head_end != std::string::npos;
  if (!peek.complete) {
    return peek;  // still arriving; the head bound is checked by the caller
  }
  std::size_t position = 0;
  while (true) {
    const std::size_t line_end = input.find("\r\n", position);
    // The head's terminator begins at |head_end|: a line that ends there is
    // the last header line and belongs to the head.
    if (line_end == std::string::npos || line_end > head_end) {
      break;
    }
    const std::string line = input.substr(position, line_end - position);
    position = line_end + 2;
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    std::string name = line.substr(0, colon);
    for (char& c : name) {
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (name != "content-length") {
      continue;
    }
    std::size_t first = colon + 1;
    while (first < line.size() && (line[first] == ' ' || line[first] == '\t')) {
      ++first;
    }
    const std::string value = line.substr(first);
    if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos) {
      peek.malformed = true;  // the full parse reports it
      return peek;
    }
    // More digits than uint64 can hold is already beyond any bound; read the
    // length without an exception, which would escape into the daemon.
    if (value.size() > 18) {
      peek.too_large = true;
      return peek;
    }
    std::uint64_t parsed = 0;
    const char* begin = value.data();
    const char* end_ptr = begin + value.size();
    const auto result = std::from_chars(begin, end_ptr, parsed, 10);
    if (result.ec != std::errc() || result.ptr != end_ptr) {
      peek.malformed = true;
      return peek;
    }
    if (parsed > kMaxBodyBytes) {
      peek.too_large = true;
      return peek;
    }
    peek.content_length = static_cast<std::size_t>(parsed);
    peek.length_seen = true;
  }
  return peek;
}

}  // namespace

PanelServer::PanelServer(PanelOptions options, PanelCallbacks callbacks)
    : options_(std::move(options)),
      callbacks_(std::move(callbacks)),
      sessions_(std::chrono::steady_clock::now) {
  if (callbacks_.now == nullptr) {
    callbacks_.now = std::chrono::steady_clock::now;
  } else {
    sessions_.set_clock(callbacks_.now);
  }
}

namespace {
// A destructor has nowhere to report to; the connections and the listener
// close on their own descriptors anyway, so a failure during teardown is
// swallowed after it has been noted on stderr.
void quiet_shutdown(PanelServer& server) noexcept {
  try {
    std::string error;
    (void)server.shutdown(error);
    if (!error.empty()) {
      std::fprintf(stderr, "panel shutdown: %s\n", error.c_str());
    }
  } catch (...) {
    std::fputs("panel shutdown: an unexpected error was ignored\n", stderr);
  }
}
}  // namespace

PanelServer::~PanelServer() { quiet_shutdown(*this); }

bool PanelServer::start(std::string& error) {
  {
    const std::scoped_lock guard(state_mutex_);
    if (state_ == PanelState::kRunning) {
      error.clear();
      return true;
    }
  }
  // start() and poll() run on different threads of the service loop, so every
  // visible transition goes through one helper that holds the state mutex.
  const auto mark_failed = [this](const std::string& message) {
    const std::scoped_lock guard(state_mutex_);
    state_ = PanelState::kFailed;
    last_error_ = message;
  };
  // Function-local static: the library lives until process exit, not until
  // start() returns (WSACleanup would retire the sockets immediately).
  static SocketLibrary socket_library;
  if (!socket_library.ok()) {
    error = "the socket library could not be initialized";
    mark_failed(error);
    return false;
  }
#ifndef _WIN32
  // A client that closes early must cost its connection, not the service:
  // writes to a dead socket report EPIPE through SSL_write instead of
  // raising SIGPIPE.
  ::signal(SIGPIPE, SIG_IGN);
#endif

  database_ = PolicyDatabase::open(options_.database_path, error);
  if (database_ == nullptr) {
    mark_failed(error);
    return false;
  }
  if (!database_->migrate(error)) {
    mark_failed(error);
    return false;
  }
  if (!provision_operator_password(error)) {
    mark_failed(error);
    return false;
  }
  if (!tls_.prepare(options_.state_dir, error)) {
    mark_failed(error);
    return false;
  }
  if (!bind_listener(error)) {
    mark_failed(error);
    return false;
  }

  {
    const std::scoped_lock guard(state_mutex_);
    state_ = PanelState::kRunning;
    last_error_.clear();
  }
  error.clear();
  audit("panel.started", {{"bind", bound_.c_str()}});
  return true;
}

bool PanelServer::provision_operator_password(std::string& error) {
  if (database_->has_operator_credential(error)) {
    error.clear();
    return true;
  }
  // First run: the password is generated here, hashed at the accepted
  // iteration count, and shown to the operator once. Nothing plaintext
  // reaches the disk.
  static constexpr std::array kAlphabet{
      'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p',
      'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'A', 'B', 'C', 'D', 'E', 'F',
      'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V',
      'W', 'X', 'Y', 'Z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
  };
  constexpr std::size_t kAlphabetSize = kAlphabet.size();
  constexpr std::size_t kPasswordLength = 24;
  std::string password;
  password.reserve(kPasswordLength);
  while (password.size() < kPasswordLength) {
    std::string raw;
    if (!random_bytes(kPasswordLength * 2, raw, error)) {
      return false;
    }
    for (const char byte : raw) {
      // Rejection sampling keeps the alphabet uniform: 256 % 62 = 8 values
      // would be overrepresented.
      const auto value = static_cast<unsigned int>(static_cast<unsigned char>(byte));
      if (value < (256U / kAlphabetSize) * kAlphabetSize) {
        password.push_back(kAlphabet[value % kAlphabetSize]);
        if (password.size() == kPasswordLength) {
          break;
        }
      }
    }
  }
  OperatorCredential credential;
  if (!hash_operator_password(password, kOperatorPbkdf2Iterations, credential, error)) {
    return false;
  }
  if (!database_->set_operator_credential(credential, error)) {
    return false;
  }
  if (callbacks_.on_provisioned_password != nullptr) {
    callbacks_.on_provisioned_password(password);
  } else {
    std::fprintf(stderr, "panel: the initial operator password is %s\n", password.c_str());
  }
  audit("panel.provisioned", {{"operator", "initial"}});
  error.clear();
  return true;
}

bool PanelServer::bind_listener(std::string& error) {
  // The address must be an exact IPv4 literal. A hostname would resolve to
  // something the operator did not choose; a wildcard is forbidden.
  in_addr address{};
  if (inet_pton(AF_INET, options_.bind_address.c_str(), &address) != 1) {
    error = "the panel bind address is not an IPv4 address: " + options_.bind_address;
    return false;
  }
  // The handoff rule: never a wildcard. A bind to 0.0.0.0 would serve the
  // panel to every network the host sits on.
  if (address.s_addr == INADDR_ANY || address.s_addr == INADDR_BROADCAST) {
    error = "the panel bind address must be an exact interface address, not a wildcard: " +
            options_.bind_address;
    return false;
  }
  const SocketFd fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == kInvalidFd) {
    error = "the panel socket could not be created";
    return false;
  }
#ifndef _WIN32
  const int reuse = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#endif
  sockaddr_in bind_address{};
  bind_address.sin_family = AF_INET;
  bind_address.sin_port = htons(static_cast<std::uint16_t>(options_.port));
  bind_address.sin_addr = address;
  if (bind(fd, reinterpret_cast<const sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
    error = "the panel cannot bind " + options_.bind_address + ":" + std::to_string(options_.port) +
            " - the interface is absent or the port is taken; refusing to fall back to a "
            "wildcard (" +
            errno_message() + ")";
    close_fd(fd);
    return false;
  }
  if (listen(fd, 8) != 0) {
    error = "the panel listener could not start (" + errno_message() + ")";
    close_fd(fd);
    return false;
  }
#ifdef _WIN32
  int address_size = sizeof(bind_address);
#else
  socklen_t address_size = sizeof(bind_address);
#endif
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&bind_address), &address_size) != 0) {
    error = "the panel could not inspect its bound address (" + errno_message() + ")";
    close_fd(fd);
    return false;
  }
  set_non_blocking(fd);
  listener_ = static_cast<std::intptr_t>(fd);
  {
    const std::scoped_lock guard(state_mutex_);
    bound_ = options_.bind_address + ":" + std::to_string(ntohs(bind_address.sin_port));
  }
  error.clear();
  return true;
}

bool PanelServer::poll(std::string& error) {
  error.clear();
  {
    const std::scoped_lock guard(state_mutex_);
    if (state_ != PanelState::kRunning) {
      error = "the panel is not running";
      return false;
    }
  }
  if (listener_ == static_cast<std::intptr_t>(kInvalidFd) || listener_ < 0) {
    return true;
  }

  // One poll over the listener and every connection: readable where input
  // may arrive, writable where an answer waits.
  std::vector<pollfd> fds;
  std::vector<std::size_t> index_by_fd;
  const auto listener_fd = static_cast<SocketFd>(listener_);
  fds.push_back({listener_fd, POLLIN, 0});
  index_by_fd.push_back(static_cast<std::size_t>(-1));
  for (std::size_t i = 0; i < connections_.size(); ++i) {
    // A writing connection may need to read again (TLS 1.3 post-handshake
    // data), so both directions stay interesting.
    short events = POLLIN;
    if (connections_[i]->stage == Connection::Stage::kWriting) {
      events = static_cast<short>(POLLIN | POLLOUT);
    }
    fds.push_back({static_cast<SocketFd>(connections_[i]->fd), events, 0});
    index_by_fd.push_back(i);
  }
  const int ready = poll_sockets(fds.data(), static_cast<nfds_t>(fds.size()), kPollTimeoutMs);
  if (ready < 0) {
    error = std::string("the panel poll failed (") + errno_message() + ")";
    const std::scoped_lock guard(state_mutex_);
    last_error_ = error;
    return false;
  }

  accept_new_connections();
  const auto now = callbacks_.now();
  // A silent client earns its drop without announcing anything: the deadline
  // sweep runs over every connection, not only the ready ones.
  std::vector<std::size_t> to_drop;
  for (std::size_t i = 0; i < connections_.size(); ++i) {
    if (connections_[i]->deadline < now) {
      to_drop.push_back(i);
    }
  }
  for (std::size_t f = 1; f < fds.size(); ++f) {
    const auto revents = static_cast<unsigned int>(fds[f].revents);
    if (revents == 0U) {
      continue;
    }
    const std::size_t index = index_by_fd[f];
    if (index == static_cast<std::size_t>(-1) || index >= connections_.size()) {
      continue;
    }
    const auto error_events =
        static_cast<unsigned int>(POLLERR) | static_cast<unsigned int>(POLLNVAL);
    if ((revents & error_events) != 0U) {
      to_drop.push_back(index);
      continue;
    }
    const bool readable = (revents & static_cast<unsigned int>(POLLIN)) != 0U;
    const bool writable = (revents & static_cast<unsigned int>(POLLOUT)) != 0U;
    bool failed = false;
    drive_connection(*connections_[index], readable, writable, failed);
    if (failed || connections_[index]->deadline < now) {
      to_drop.push_back(index);
    }
  }
  // Drops happen after the loop: erasing while driving would shift the
  // indices the loop still walks.
  std::sort(to_drop.begin(), to_drop.end(), std::greater<>());
  to_drop.erase(std::unique(to_drop.begin(), to_drop.end()), to_drop.end());
  for (const std::size_t index : to_drop) {
    drop_connection(index);
  }
  return true;
}

// The peer address as a literal, or empty when getpeername-shaped data is
// unusable. An unusable source cannot be throttled per peer; the panel still
// answers it (an empty source is exempt in LoginThrottle).
std::string peer_literal(const sockaddr_storage& peer) {
  std::array<char, INET6_ADDRSTRLEN> text{};
  const char* rendered = nullptr;
  if (peer.ss_family == AF_INET) {
    const auto* address = reinterpret_cast<const sockaddr_in*>(&peer);
    rendered = inet_ntop(AF_INET, &address->sin_addr, text.data(), text.size());
  } else if (peer.ss_family == AF_INET6) {
    const auto* address = reinterpret_cast<const sockaddr_in6*>(&peer);
    rendered = inet_ntop(AF_INET6, &address->sin6_addr, text.data(), text.size());
  }
  return rendered != nullptr ? std::string(text.data()) : std::string();
}

void PanelServer::accept_new_connections() {
  while (true) {
    sockaddr_storage peer{};
    socklen_t peer_length = sizeof(peer);
    const SocketFd fd =
        accept(static_cast<SocketFd>(listener_), reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (fd == kInvalidFd) {
      return;  // nothing pending (the socket is non-blocking)
    }
    if (connections_.size() >= kMaxConnections) {
      // Over the limit the panel sheds work instead of holding it.
      close_fd(fd);
      continue;
    }
    auto connection = std::make_unique<Connection>();
    connection->fd = static_cast<Connection::SocketFd>(fd);
    connection->ssl.reset(SSL_new(tls_.server_context()));
    if (connection->ssl == nullptr) {
      close_fd(fd);
      continue;
    }
    SSL_set_fd(connection->ssl.get(), static_cast<int>(fd));
    SSL_set_accept_state(connection->ssl.get());
    connection->deadline = callbacks_.now() + kConnectionBudget;
    connection->source = peer_literal(peer);
    set_non_blocking(fd);
    connections_.push_back(std::move(connection));
  }
}

bool PanelServer::drive_handshake(Connection& connection) {
  const int rc = SSL_accept(connection.ssl.get());
  if (rc == 1) {
    connection.stage = Connection::Stage::kReading;
    return false;
  }
  // A plain-HTTP or broken client: drop, never crash. A stalled handshake
  // keeps its connection until the deadline.
  const int reason = SSL_get_error(connection.ssl.get(), rc);
  return reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE;
}

bool PanelServer::drive_reading(Connection& connection, bool readable) {
  if (!readable) {
    return false;
  }
  const std::array<char, 16384> buffer{};
  while (true) {
    const int got = SSL_read(connection.ssl.get(), const_cast<char*>(buffer.data()),
                             static_cast<int>(buffer.size()));
    if (got > 0) {
      connection.input.append(buffer.data(), static_cast<std::size_t>(got));
      const ReadVerdict verdict = consume_input(connection);
      if (verdict == ReadVerdict::kWaiting) {
        continue;
      }
      return verdict == ReadVerdict::kFailed;
    }
    // Clean EOF or a protocol error: nothing more to read.
    const int reason = SSL_get_error(connection.ssl.get(), got);
    return reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE;
  }
}

bool PanelServer::drive_writing(Connection& connection) {
  while (connection.sent < connection.output.size()) {
    const int put = SSL_write(connection.ssl.get(), connection.output.data() + connection.sent,
                              static_cast<int>(connection.output.size() - connection.sent));
    if (put > 0) {
      connection.sent += static_cast<std::size_t>(put);
      continue;
    }
    const int reason = SSL_get_error(connection.ssl.get(), put);
    return reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE;
  }
  SSL_shutdown(connection.ssl.get());
  return true;  // done: the answer is out, close the connection
}

PanelServer::ReadVerdict PanelServer::consume_input(Connection& connection) {
  // Refuse before buffering a body that cannot be accepted.
  const HeadPeek peek = peek_head(connection.input);
  if (peek.malformed) {
    connection.output = http_response(error_response(400, "the request head is not readable"));
    connection.stage = Connection::Stage::kWriting;
    return ReadVerdict::kResponding;
  }
  if (peek.too_large) {
    connection.output =
        http_response(error_response(413, "the body exceeds what the panel accepts"));
    connection.stage = Connection::Stage::kWriting;
    return ReadVerdict::kResponding;
  }
  if (!peek.complete) {
    if (connection.input.size() > kMaxHeadBytes) {
      connection.output = http_response(error_response(400, "the head exceeds the limit"));
      connection.stage = Connection::Stage::kWriting;
      return ReadVerdict::kResponding;
    }
    return ReadVerdict::kWaiting;
  }
  const std::size_t head_end = connection.input.find("\r\n\r\n");
  if (peek.length_seen && connection.input.size() < head_end + 4 + peek.content_length) {
    return ReadVerdict::kWaiting;  // the body is still on its way
  }
  handle_request(connection);
  return ReadVerdict::kResponding;
}

void PanelServer::drive_connection(Connection& connection, bool readable, bool writable,
                                   bool& failed) {
  failed = false;
  (void)writable;  // the write stage is driven by the poll loop, not the flag
  switch (connection.stage) {
    case Connection::Stage::kHandshake:
      failed = drive_handshake(connection);
      break;
    case Connection::Stage::kReading:
      failed = drive_reading(connection, readable);
      break;
    case Connection::Stage::kWriting:
      failed = drive_writing(connection);
      break;
  }
}

void PanelServer::close_connection(Connection& connection) {
  if (connection.ssl != nullptr) {
    SSL_shutdown(connection.ssl.get());  // best effort on a stalled client
  }
  connection.ssl.reset();
  if (connection.fd != -1) {
    close_fd(static_cast<SocketFd>(connection.fd));
    connection.fd = -1;
  }
}

void PanelServer::drop_connection(std::size_t index) {
  if (index >= connections_.size()) {
    return;
  }
  close_connection(*connections_[index]);
  connections_.erase(connections_.begin() + static_cast<std::ptrdiff_t>(index));
}

void PanelServer::handle_request(Connection& connection) {
  std::string parse_error;
  HttpRequest request;
  const HttpParseStatus status = parse_http_request(connection.input, request, parse_error);
  if (status == HttpParseStatus::kTooLarge) {
    connection.output = http_response(error_response(413, parse_error));
    connection.stage = Connection::Stage::kWriting;
    return;
  }
  if (status != HttpParseStatus::kOk) {
    connection.output = http_response(error_response(400, parse_error));
    connection.stage = Connection::Stage::kWriting;
    return;
  }
  const HttpResponse response = dispatch(request, connection.source);
  connection.output = http_response(response);
  if (request.method == "HEAD") {
    // The body is stated in Content-Length but not sent.
    const std::size_t head_end = connection.output.find("\r\n\r\n");
    if (head_end != std::string::npos) {
      connection.output.resize(head_end + 4);
    }
  }
  connection.stage = Connection::Stage::kWriting;
}

std::string PanelServer::session_cookie(const HttpRequest& request) {
  const std::string header = request.header("cookie");
  const std::string want = "gk_session=";
  std::size_t position = 0;
  while ((position = header.find(want, position)) != std::string::npos) {
    const std::size_t end = header.find_first_of(";\r\n", position);
    if (end == std::string::npos) {
      return header.substr(position + want.size());
    }
    return header.substr(position + want.size(), end - position - want.size());
  }
  return {};
}

std::string PanelServer::form_field(const HttpRequest& request, const char* name) {
  bool ok = false;
  for (const auto& [field, value] : parse_form(request.body, ok)) {
    if (field == name) {
      return value;
    }
  }
  return {};
}

HttpResponse PanelServer::error_response(int status, const std::string& detail) {
  PanelPage page;
  page.status = status;
  page.title = reason_for(status);
  page.body_html = "<p>" + html_escape(detail) + "</p>";
  return simple_page(page);
}

HttpResponse PanelServer::login_page() {
  // One pre-session token at a time: the form echoes what the cookie set,
  // so a cross-site form cannot log the operator in against their will.
  std::string error;
  std::string bytes;
  if (!random_bytes(32, bytes, error)) {
    return error_response(500, "the random source failed");
  }
  std::string token;
  token.reserve(64);
  for (const char byte : bytes) {
    const auto value = static_cast<unsigned int>(static_cast<unsigned char>(byte));
    token.push_back("0123456789abcdef"[value / 16U]);
    token.push_back("0123456789abcdef"[value % 16U]);
  }
  pending_login_token_ = token;
  pending_login_expires_ = callbacks_.now() + std::chrono::seconds(kLoginTokenSeconds);

  PanelPage page;
  page.status = 200;
  page.title = "Sign in";
  page.body_html =
      R"html(<form method="post" action="/login">)html"
      R"html(<input type="hidden" name="token" value=")html" +
      token +
      R"html("><label>Operator password<input type="password" name="password"></label>)html"
      R"html(<input type="submit" value="Sign in"></form>)html";
  HttpResponse response = simple_page(page);
  response.headers.emplace_back(
      "Set-Cookie", "gk_login=" + token + "; HttpOnly; SameSite=Strict; Secure; Path=/login");
  return response;
}

HttpResponse PanelServer::login_submit(const HttpRequest& request, const std::string& source) {
  const std::chrono::steady_clock::time_point now = callbacks_.now();
  // A locked source is refused before any password work happens: the
  // verification cost is part of what a password-guessing flood costs.
  if (login_throttle_.is_locked(source, now)) {
    audit("panel.throttled", {{"outcome", "locked"}});
    HttpResponse response = error_response(429, "too many failed logins; try again later");
    const std::chrono::seconds remaining = login_throttle_.seconds_remaining(source, now);
    response.headers.emplace_back("Retry-After", std::to_string(remaining.count()));
    return response;
  }
  const std::string header = request.header("cookie");
  const std::string want = "gk_login=";
  std::string login_cookie;
  std::size_t position = header.find(want);
  if (position != std::string::npos) {
    const std::size_t end = header.find_first_of(";\r\n", position);
    if (end == std::string::npos) {
      login_cookie = header.substr(position + want.size());
    } else {
      login_cookie = header.substr(position + want.size(), end - position - want.size());
    }
  }
  const std::string form_token = form_field(request, "token");
  const std::string password = form_field(request, "password");
  const bool token_ok = !pending_login_token_.empty() &&
                        pending_login_expires_ > callbacks_.now() &&
                        login_cookie == pending_login_token_ && form_token == pending_login_token_;
  pending_login_token_.clear();

  std::string credential_error;
  const OperatorCredential credential = database_->operator_credential(credential_error);
  std::string verify_error;
  if (!token_ok || !verify_operator_password(password, credential, verify_error)) {
    login_throttle_.register_failure(source, now);
    audit("panel.login", {{"outcome", "refused"}});
    return error_response(401, "the password or the login token is wrong");
  }
  login_throttle_.reset(source);

  SessionTokens tokens;
  std::string error;
  if (!sessions_.start(tokens, error)) {
    return error_response(500, error);
  }
  audit("panel.login", {{"outcome", "accepted"}});
  HttpResponse response = redirect_to("/status");
  response.headers.emplace_back("Set-Cookie", "gk_session=" + tokens.session +
                                                  "; HttpOnly; SameSite=Strict; Secure; "
                                                  "Path=/; Max-Age=1800");
  response.headers.emplace_back(
      "Set-Cookie", "gk_login=; HttpOnly; SameSite=Strict; Secure; Path=/login; Max-Age=0");
  return response;
}

HttpResponse PanelServer::password_page() {
  PanelPage page;
  page.status = 200;
  page.title = "Change the operator password";
  page.csrf_token = sessions_.csrf_token();
  page.body_html =
      R"html(<form method="post" action="/password">)html"
      R"html(<input type="hidden" name="csrf" value=")html" +
      page.csrf_token +
      R"html("><label>Current password<input type="password" name="current_password"></label>)html"
      R"html(<label>New password (at least 12 characters)<input type="password" name="new_password"></label>)html"
      R"html(<button type="submit">Change</button></form>)html";
  return simple_page(page);
}

HttpResponse PanelServer::password_submit(const HttpRequest& request) {
  const std::string current = form_field(request, "current_password");
  const std::string replacement = form_field(request, "new_password");
  std::string credential_error;
  const OperatorCredential credential = database_->operator_credential(credential_error);
  std::string verify_error;
  if (!verify_operator_password(current, credential, verify_error)) {
    audit("panel.password_change", {{"outcome", "refused"}});
    return error_response(401, "the current password is wrong");
  }
  // The record's rules: long enough to survive guessing, and not a
  // restatement of the password it replaces.
  if (replacement.size() < kMinPasswordLength) {
    return error_response(400, "the new password is too short (at least 12 characters)");
  }
  if (replacement == current) {
    return error_response(400, "the new password must differ from the current one");
  }
  OperatorCredential updated;
  if (!hash_operator_password(replacement, kOperatorPbkdf2Iterations, updated, credential_error)) {
    return error_response(500, "the password could not be hashed");
  }
  if (!database_->set_operator_credential(updated, credential_error)) {
    return error_response(500, "the password could not be stored");
  }
  // The credential changed, so every session it authenticated is over: the
  // operator signs in again with the new password, and a session an
  // attacker may have copied dies with the old credential.
  sessions_.end();
  audit("panel.password_changed", {{"outcome", "accepted"}});
  HttpResponse response = redirect_to("/login");
  response.headers.emplace_back(
      "Set-Cookie", "gk_session=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0");
  response.headers.emplace_back(
      "Set-Cookie", "gk_login=; HttpOnly; SameSite=Strict; Secure; Path=/login; Max-Age=0");
  return response;
}

HttpResponse PanelServer::logout_submit(const HttpRequest& request) {
  (void)request;  // the form carries the CSRF token, checked by dispatch
  sessions_.end();
  audit("panel.logout", {});
  HttpResponse response = redirect_to("/login");
  response.headers.emplace_back(
      "Set-Cookie", "gk_session=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0");
  return response;
}

HttpResponse PanelServer::status_json() {
  std::string error;
  const PolicyRow policy = database_->latest_policy(error);
  json body;
  body["panel"] = "running";
  body["bound"] = bound_;
  body["tls"] = true;
  body["policy_version"] = policy.version;
  body["session_open"] = !sessions_.csrf_token().empty();
  return json_response(200, "OK", body.dump());
}

HttpResponse PanelServer::policy_page() {
  std::string error;
  const PolicyRow policy = database_->latest_policy(error);
  PanelPage page;
  page.status = 200;
  page.title = "Policy";
  page.body_html =
      R"html(<form method="post" action="/policy">)html"
      R"html(<input type="hidden" name="csrf" value=")html" +
      sessions_.csrf_token() + R"html("><textarea name="policy" rows="16" cols="80">)html" +
      html_escape(policy.json) + R"html(</textarea><input type="submit" value="Apply"></form>)html";
  page.csrf_token = sessions_.csrf_token();
  return simple_page(page);
}

HttpResponse PanelServer::policy_submit(const HttpRequest& request) {
  const std::string policy_text = form_field(request, "policy");
  std::string parse_error;
  const auto policy = Policy::from_json(policy_text, parse_error);
  if (policy == nullptr) {
    audit("panel.policy_update", {{"outcome", "invalid"}});
    return error_response(400, "the policy is not valid: " + parse_error);
  }
  std::error_code ec;
  write_file_atomic(options_.policy_source_path, policy_text, ec);
  if (ec) {
    audit("panel.policy_update", {{"outcome", "store failed"}});
    return error_response(500, "the policy source could not be written: " + ec.message());
  }
  std::string apply_error;
  if (callbacks_.on_policy_change == nullptr || !callbacks_.on_policy_change(apply_error)) {
    // The policy source holds the new text; the next successful service tick
    // applies it through the validated path. The answer says so instead of
    // claiming a refusal the next tick may already have undone.
    audit("panel.policy_update", {{"outcome", "deferred"}});
    return error_response(409,
                          "the service did not apply the policy now; it stays as the "
                          "policy source (" +
                              apply_error + ")");
  }
  audit("panel.policy_update", {{"outcome", "applied"}});
  PanelPage page;
  page.status = 200;
  page.title = "Policy applied";
  page.body_html = R"html(<p>The policy is in force.</p>)html";
  page.csrf_token = sessions_.csrf_token();
  return simple_page(page);
}

// --- The peers (ADR 0007, point 5, as amended by ADR 0008) ---

std::string PanelServer::peers_source_json(
    const std::vector<std::pair<std::string, std::string>>& entries) {
  json array = json::array();
  for (const auto& [address, policy_json] : entries) {
    json entry;
    entry["address"] = address;
    // An empty document means "the active policy"; a stored document goes in
    // normalized, which is what the service's parser reads back.
    entry["policy"] = policy_json.empty() ? json("active") : json::parse(policy_json);
    array.push_back(std::move(entry));
  }
  return array.dump();
}

HttpResponse PanelServer::apply_peers_change(const std::string& source, const char* action) {
  std::error_code ec;
  write_file_atomic(options_.peers_source_path, source, ec);
  if (ec) {
    audit("panel.peers_update", {{"outcome", "store failed"}, {"action", action}});
    return error_response(500, "the peers source could not be written: " + ec.message());
  }
  std::string apply_error;
  if (callbacks_.on_peers_change == nullptr || !callbacks_.on_peers_change(apply_error)) {
    // The peers source holds the new text; the next successful service tick
    // applies it through the validated path. The answer says so instead of
    // claiming a refusal the next tick may already have undone.
    audit("panel.peers_update", {{"outcome", "deferred"}, {"action", action}});
    return error_response(409,
                          "the service did not apply the peers now; they stay as the "
                          "peers source (" +
                              apply_error + ")");
  }
  audit("panel.peers_update", {{"outcome", "applied"}, {"action", action}});
  PanelPage page;
  page.status = 200;
  page.title = "Peers applied";
  page.body_html = R"html(<p>The peers are in force.</p>)html";
  page.csrf_token = sessions_.csrf_token();
  return simple_page(page);
}

HttpResponse PanelServer::peers_page() {
  std::string error;
  const std::vector<PeerRow> peers = database_->peers(error);
  if (!error.empty()) {
    return error_response(500, "the peers could not be read: " + error);
  }
  const std::vector<PolicyRow> versions = database_->policies(error);
  if (!error.empty()) {
    return error_response(500, "the policy versions could not be read: " + error);
  }
  PanelPage page;
  page.status = 200;
  page.title = "Peers";
  page.csrf_token = sessions_.csrf_token();
  std::string body = R"html(<h2>Enrolled peers</h2>)html";
  if (peers.empty()) {
    body += R"html(<p>No peer is enrolled.</p>)html";
  } else {
    body += R"html(<table><tr><th>Address</th><th>Policy</th><th></th></tr>)html";
    for (const PeerRow& peer : peers) {
      body += "<tr><td>" + html_escape(peer.address) + "</td><td>";
      // The store's accepted state; a peer without a version rides the
      // resolver's active policy.
      if (peer.policy_version == 0) {
        body += "the active policy";
      } else {
        body += "version " + std::to_string(peer.policy_version);
      }
      body += "</td><td>";
      body += R"html(<form method="post" action="/peers/withdraw" style="display:inline">)html"
              R"html(<input type="hidden" name="csrf" value=")html" +
              html_escape(page.csrf_token) +
              R"html("><input type="hidden" name="address" value=")html" +
              html_escape(peer.address) +
              R"html("><input type="submit" value="Withdraw"></form>)html";
      body += "</td></tr>";
    }
    body += "</table>";
  }
  body += R"html(<h2>Enrol a peer</h2>)html";
  body += R"html(<form method="post" action="/peers/enroll">)html"
          R"html(<input type="hidden" name="csrf" value=")html" +
          html_escape(page.csrf_token) +
          R"html("><label>Address<input type="text" name="address"></label>)html"
          R"html(<label>Policy<select name="policy">)html"
          R"html(<option value="active">the active policy</option>)html";
  for (const PolicyRow& version : versions) {
    body += "<option value=\"version:" + std::to_string(version.version) + "\">version " +
            std::to_string(version.version) + "</option>";
  }
  body += R"html(</select></label><input type="submit" value="Enrol"></form>)html";
  page.body_html = std::move(body);
  return simple_page(page);
}

// The accepted peers as source entries, oldest first. False and |error|
// filled when a stored document no longer parses.
bool stored_peer_entries(PolicyDatabase& database,
                         std::vector<std::pair<std::string, std::string>>& entries,
                         std::string& error) {
  const std::vector<PeerRow> peers = database.peers(error);
  if (!error.empty()) {
    return false;
  }
  entries.clear();
  entries.reserve(peers.size());
  for (const PeerRow& peer : peers) {
    if (peer.policy_version == 0) {
      entries.emplace_back(peer.address, "");
      continue;
    }
    const PolicyRow stored = database.policy_version(peer.policy_version, error);
    if (!error.empty()) {
      return false;
    }
    if (stored.version == 0 || json::parse(stored.json, nullptr, false).is_discarded()) {
      error = "the stored policy of peer " + peer.address + " no longer parses";
      return false;
    }
    entries.emplace_back(peer.address, stored.json);
  }
  return true;
}

// The peer's address becomes an access-control-tag mapping and an RPZ tag,
// so it must name a specific host: an IPv4 literal, and neither the wildcard
// nor the broadcast address - the same discipline the panel's own bind
// follows. False and |error| filled otherwise.
bool enrollable_peer_address(const std::string& address, std::string& error) {
  std::string label;
  if (!peer_label(address, label, error)) {
    return false;
  }
  in_addr parsed{};
  if (inet_pton(AF_INET, address.c_str(), &parsed) != 1) {
    error = "a peer address must be an IPv4 literal: " + address;
    return false;
  }
  const auto host = ntohl(parsed.s_addr);
  if (host == 0 || host == 0xffffffffU) {
    error = "a peer address must be a specific host, not " + address;
    return false;
  }
  return true;
}

HttpResponse PanelServer::peers_enroll(const HttpRequest& request) {
  const std::string address = form_field(request, "address");
  const std::string choice = form_field(request, "policy");
  // The same rule peer_views enforces on the source; the service's
  // validated path stays the authority.
  std::string error;
  if (!enrollable_peer_address(address, error)) {
    audit("panel.peers_update", {{"outcome", "invalid"}, {"action", "enroll"}});
    return error_response(400, error);
  }
  std::string policy_json;
  if (choice != "active") {
    const std::string prefix = "version:";
    if (choice.rfind(prefix, 0) != 0) {
      audit("panel.peers_update", {{"outcome", "invalid"}, {"action", "enroll"}});
      return error_response(400, "the policy must be \"active\" or a stored version");
    }
    const std::string number_text = choice.substr(prefix.size());
    std::int64_t version = 0;
    const auto [end, ec] =
        std::from_chars(number_text.data(), number_text.data() + number_text.size(), version);
    if (ec != std::errc() || end != number_text.data() + number_text.size() || version <= 0) {
      audit("panel.peers_update", {{"outcome", "invalid"}, {"action", "enroll"}});
      return error_response(400, "no stored policy version " + number_text);
    }
    const PolicyRow stored = database_->policy_version(version, error);
    if (!error.empty() || stored.version == 0 || stored.json.empty() ||
        json::parse(stored.json, nullptr, false).is_discarded()) {
      audit("panel.peers_update", {{"outcome", "invalid"}, {"action", "enroll"}});
      return error_response(400, "no stored policy version " + number_text);
    }
    policy_json = stored.json;
  }
  std::vector<std::pair<std::string, std::string>> entries;
  if (!stored_peer_entries(*database_, entries, error)) {
    return error_response(500, "the accepted peers could not be read: " + error);
  }
  // One enrollment per address: the peer layout refuses an address twice, so
  // a re-enrollment replaces the peer's policy.
  bool replaced = false;
  for (auto& [enrolled, policy] : entries) {
    if (enrolled == address) {
      policy = policy_json;
      replaced = true;
    }
  }
  if (!replaced) {
    entries.emplace_back(address, policy_json);
  }
  return apply_peers_change(peers_source_json(entries), "enroll");
}

HttpResponse PanelServer::peers_withdraw(const HttpRequest& request) {
  const std::string address = form_field(request, "address");
  std::string error;
  if (!enrollable_peer_address(address, error)) {
    audit("panel.peers_update", {{"outcome", "invalid"}, {"action", "withdraw"}});
    return error_response(400, error);
  }
  std::vector<std::pair<std::string, std::string>> entries;
  if (!stored_peer_entries(*database_, entries, error)) {
    return error_response(500, "the accepted peers could not be read: " + error);
  }
  const auto enrolled = std::find_if(entries.begin(), entries.end(), [&address](const auto& entry) {
    return entry.first == address;
  });
  if (enrolled == entries.end()) {
    audit("panel.peers_update", {{"outcome", "invalid"}, {"action", "withdraw"}});
    return error_response(400, "the peer " + address + " is not enrolled");
  }
  entries.erase(enrolled);
  return apply_peers_change(peers_source_json(entries), "withdraw");
}

HttpResponse PanelServer::counters_json() const {
  std::string error;
  const std::vector<CounterRow> rows = database_->counters(error);
  json body = json::array();
  for (const CounterRow& row : rows) {
    body.push_back(
        {{"day", row.day}, {"allow", row.allow}, {"deny", row.deny}, {"error", row.error}});
  }
  return json_response(200, "OK", body.dump());
}

HttpResponse PanelServer::audit_json() const {
  json body = json::array();
  for (const std::string& line : audit_tail(options_.audit_path)) {
    // Each line is one audit record; the trail is named-field only by
    // construction, so nothing here needs redaction.
    body.push_back(json::parse(line, nullptr, false));
  }
  return json_response(200, "OK", body.dump());
}

namespace {
// One route: the exact target, the methods it speaks, and whether a
// state-changing request needs the CSRF token.
struct Route {
  const char* target;
  bool get;
  bool post;
  bool csrf_on_post;
};

constexpr std::array<Route, 10> kRoutes{
    {
        {"/login", true, true, false},
        {"/logout", false, true, true},
        {"/status", true, false, false},
        {"/policy", true, true, true},
        {"/peers", true, false, false},
        {"/peers/enroll", false, true, true},
        {"/peers/withdraw", false, true, true},
        {"/password", true, true, true},
        {"/counters", true, false, false},
        {"/audit", true, false, false},
    },
};

constexpr const Route* find_route(const std::string& target, bool peers_enabled) {
  for (const Route& route : kRoutes) {
    if (target == route.target) {
      // Without a peers source the panel has nothing to write the peer
      // changes to; the routes do not exist instead of failing later.
      if (!peers_enabled && target.rfind("/peers", 0) == 0) {
        return nullptr;
      }
      return &route;
    }
  }
  return nullptr;
}
}  // namespace

HttpResponse PanelServer::dispatch(const HttpRequest& request, const std::string& source) {
  const Route* route = find_route(request.target, !options_.peers_source_path.empty());
  if (route == nullptr) {
    return error_response(404, "no such route: " + request.target);
  }
  const bool get_allowed = route->get && (request.method == "GET" || request.method == "HEAD");
  const bool post_allowed = route->post && request.method == "POST";
  if (!get_allowed && !post_allowed) {
    // The HTTP subset knows GET, HEAD, POST and PUT; another method is a
    // malformed request before routing happens.
    if (request.method == "PUT") {
      return error_response(405, "this route does not speak PUT");
    }
    return error_response(400, "the method is not one of GET, HEAD, POST, PUT");
  }
  // Login is the one route before any session exists.
  if (request.target == "/login") {
    return request.method == "GET" ? login_page() : login_submit(request, source);
  }
  const bool authenticated = sessions_.session_is_valid(session_cookie(request));
  if (!authenticated) {
    return error_response(401, "the session is missing or expired");
  }
  if (request.method == "POST" && route->csrf_on_post &&
      !sessions_.csrf_is_valid(form_field(request, "csrf"))) {
    audit("panel.csrf_rejected", {{"route", route->target}});
    return error_response(403, "the CSRF token is missing or wrong");
  }
  return request.method == "POST" ? post_route(request) : get_route(request);
}

HttpResponse PanelServer::get_route(const HttpRequest& request) {
  // GET and HEAD read; /password's form is the one GET outside the JSON set.
  if (request.target == "/status") {
    return status_json();
  }
  if (request.target == "/counters") {
    return counters_json();
  }
  if (request.target == "/audit") {
    return audit_json();
  }
  if (request.target == "/password") {
    return password_page();
  }
  if (request.target == "/peers") {
    return peers_page();
  }
  return policy_page();
}

HttpResponse PanelServer::post_route(const HttpRequest& request) {
  if (request.target == "/logout") {
    return logout_submit(request);
  }
  if (request.target == "/password") {
    return password_submit(request);
  }
  if (request.target == "/peers/enroll") {
    return peers_enroll(request);
  }
  if (request.target == "/peers/withdraw") {
    return peers_withdraw(request);
  }
  return policy_submit(request);
}

void PanelServer::audit(const std::string& event,
                        std::initializer_list<std::pair<const char*, const char*>> fields) const {
  if (options_.audit_path.empty()) {
    return;
  }
  AuditLog trail(options_.audit_path);
  std::error_code ec;
  trail.record(event, fields, ec);
}

bool PanelServer::shutdown(std::string& error) {
  for (auto& connection : connections_) {
    close_connection(*connection);
  }
  connections_.clear();
  if (listener_ != static_cast<std::intptr_t>(kInvalidFd) && listener_ >= 0) {
    close_fd(static_cast<SocketFd>(listener_));
  }
  listener_ = -1;
  bound_.clear();
  pending_login_token_.clear();
  sessions_.end();
  database_.reset();
  bool was_running = false;
  {
    const std::scoped_lock guard(state_mutex_);
    was_running = state_ == PanelState::kRunning;
    state_ = PanelState::kStopped;
    last_error_.clear();
  }
  if (was_running) {
    audit("panel.stopped", {});
  }
  error.clear();
  return true;
}

PanelState PanelServer::state() const {
  const std::scoped_lock guard(state_mutex_);
  return state_;
}

std::string PanelServer::last_error() const {
  const std::scoped_lock guard(state_mutex_);
  return last_error_;
}

std::string PanelServer::bound() const {
  const std::scoped_lock guard(state_mutex_);
  return bound_;
}

}  // namespace gatekeeper
