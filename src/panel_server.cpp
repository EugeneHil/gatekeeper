#include "panel_server.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

#include "audit_log.hpp"
#include "fs_util.hpp"
#include "policy.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <csignal>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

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
constexpr auto kConnectionBudget = std::chrono::seconds(10);
// The head alone is bounded; beyond it the request is refused before any
// body byte is buffered.
constexpr std::size_t kMaxHeadBytes = 40 * 1024;
constexpr std::size_t kMaxBodyBytes = 256 * 1024;  // the HTTP subset's bound
constexpr std::size_t kMaxConnections = 8;
constexpr int kPollTimeoutMs = 200;
constexpr std::size_t kLoginTokenSeconds = 300;  // the pre-session token's life
constexpr std::size_t kAuditTailEntries = 50;
constexpr std::size_t kAuditTailBytes = 64 * 1024;
constexpr std::size_t kMaxFormFields = 64;
constexpr std::size_t kMaxFormFieldBytes = 4096;

// RAII for the Windows socket library; nothing on POSIX.
struct SocketLibrary {
  SocketLibrary() {
#ifdef _WIN32
    WSADATA data{};
    started_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
#endif
  }
  ~SocketLibrary() {
#ifdef _WIN32
    if (started_) {
      WSACleanup();
    }
#endif
  }
  bool ok() const {
#ifdef _WIN32
    return started_;
#else
    return true;
#endif
  }

 private:
#ifdef _WIN32
  bool started_ = false;
#endif
};

void set_non_blocking(SocketFd fd) {
#ifdef _WIN32
  u_long mode = 1;
  ioctlsocket(fd, FIONBIO, &mode);
#else
  const int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

[[nodiscard]] std::string errno_message() {
#ifdef _WIN32
  char buffer[80] = {};
  strerror_s(buffer, sizeof(buffer), errno);
  return buffer;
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

HttpResponse simple_page(int status, const std::string& reason, const std::string& title,
                         const std::string& body_html, const std::string& csrf_token) {
  std::string chrome =
      "<p><a href=\"/status\">status</a> <a href=\"/policy\">policy</a> "
      "<a href=\"/counters\">counters</a> <a href=\"/audit\">audit</a>";
  if (!csrf_token.empty()) {
    chrome += " <form method=\"post\" action=\"/logout\" style=\"display:inline\">"
              "<input type=\"hidden\" name=\"csrf\" value=\"" +
              html_escape(csrf_token) + "\"><input type=\"submit\" value=\"Sign out\"></form>";
  }
  chrome += "</p>";
  HttpResponse response;
  response.status = status;
  response.reason = reason;
  response.content_type = "text/html";
  response.body = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Gatekeeper - " +
                  title + "</title></head><body><h1>" + title + "</h1>" + body_html + chrome +
                  "</body></html>";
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

HttpResponse redirect_to(const std::string& target, const std::string& set_cookie) {
  HttpResponse response;
  response.status = 303;
  response.reason = "See Other";
  response.content_type = "text/html";
  response.body = "";
  response.headers.emplace_back("Location", target);
  if (!set_cookie.empty()) {
    response.headers.emplace_back("Set-Cookie", set_cookie);
  }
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

// The content length the head announces, and whether the head is complete.
// |too_large| marks a length beyond the bound the subset accepts; the panel
// refuses such a request before buffering any body byte. False means the
// head itself is malformed.
[[nodiscard]] bool peek_content_length(const std::string& input, std::size_t& content_length,
                                       bool& seen, bool& too_large, bool& head_complete) {
  seen = false;
  too_large = false;
  content_length = 0;
  const std::size_t head_end = input.find("\r\n\r\n");
  head_complete = head_end != std::string::npos;
  if (!head_complete) {
    return true;  // still arriving; the head bound is checked by the caller
  }
  std::size_t position = 0;
  while (true) {
    const std::size_t line_end = input.find("\r\n", position);
    if (line_end == std::string::npos || line_end >= head_end) {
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
      return false;  // malformed: the full parse reports it
    }
    const unsigned long long parsed = std::stoull(value);
    if (parsed > kMaxBodyBytes) {
      too_large = true;
      return true;
    }
    content_length = static_cast<std::size_t>(parsed);
    seen = true;
  }
  return true;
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

PanelServer::~PanelServer() {
  std::string ignored;
  shutdown(ignored);
}

bool PanelServer::start(std::string& error) {
  if (state_ == PanelState::kRunning) {
    error.clear();
    return true;
  }
  static SocketLibrary socket_library;
  if (!socket_library.ok()) {
    error = "the socket library could not be initialized";
    state_ = PanelState::kFailed;
    last_error_ = error;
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
    state_ = PanelState::kFailed;
    last_error_ = error;
    return false;
  }
  if (!database_->migrate(error)) {
    state_ = PanelState::kFailed;
    last_error_ = error;
    return false;
  }
  if (!provision_operator_password(error)) {
    state_ = PanelState::kFailed;
    last_error_ = error;
    return false;
  }
  if (!tls_.prepare(options_.state_dir, error)) {
    state_ = PanelState::kFailed;
    last_error_ = error;
    return false;
  }
  if (!bind_listener(error)) {
    state_ = PanelState::kFailed;
    last_error_ = error;
    return false;
  }

  state_ = PanelState::kRunning;
  last_error_.clear();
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
  static constexpr char kAlphabet[] =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  constexpr std::size_t kAlphabetSize = sizeof(kAlphabet) - 1;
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
    error = "the panel cannot bind " + options_.bind_address + ":" +
            std::to_string(options_.port) +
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
  set_non_blocking(fd);
  listener_ = static_cast<std::intptr_t>(fd);
  bound_ = options_.bind_address + ":" + std::to_string(options_.port);
  error.clear();
  return true;
}

bool PanelServer::poll(std::string& error) {
  error.clear();
  if (state_ != PanelState::kRunning) {
    error = "the panel is not running";
    return false;
  }
  if (listener_ == static_cast<std::intptr_t>(kInvalidFd) || listener_ < 0) {
    return true;
  }

  // One poll over the listener and every connection: readable where input
  // may arrive, writable where an answer waits.
  std::vector<pollfd> fds;
  std::vector<std::size_t> index_by_fd;
  const SocketFd listener_fd = static_cast<SocketFd>(listener_);
  fds.push_back({listener_fd, POLLIN, 0});
  index_by_fd.push_back(static_cast<std::size_t>(-1));
  for (std::size_t i = 0; i < connections_.size(); ++i) {
    short events = POLLIN;
    if (connections_[i]->stage == Connection::Stage::kWriting) {
      events = POLLOUT;
    }
    fds.push_back({connections_[i]->fd, events, 0});
    index_by_fd.push_back(i);
  }
  const int ready = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), kPollTimeoutMs);
  if (ready < 0) {
    error = std::string("the panel poll failed (") + errno_message() + ")";
    last_error_ = error;
    return false;
  }

  accept_new_connections();
  const auto now = callbacks_.now();
  std::vector<std::size_t> to_drop;
  for (std::size_t f = 1; f < fds.size(); ++f) {
    const short revents = fds[f].revents;
    if (revents == 0) {
      continue;
    }
    const std::size_t index = index_by_fd[f];
    if (index == static_cast<std::size_t>(-1) || index >= connections_.size()) {
      continue;
    }
    if ((revents & (POLLERR | POLLNVAL)) != 0) {
      to_drop.push_back(index);
      continue;
    }
    const bool readable = (revents & POLLIN) != 0;
    const bool writable = (revents & POLLOUT) != 0;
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

void PanelServer::accept_new_connections() {
  while (true) {
    const SocketFd fd = accept(static_cast<SocketFd>(listener_), nullptr, nullptr);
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
    set_non_blocking(fd);
    connections_.push_back(std::move(connection));
  }
}

void PanelServer::drive_connection(Connection& connection, bool readable, bool writable,
                                   bool& failed) {
  failed = false;
  (void)writable;  // the write stage is driven by the poll loop, not the flag
  if (connection.stage == Connection::Stage::kHandshake) {
    const int rc = SSL_accept(connection.ssl.get());
    if (rc == 1) {
      connection.stage = Connection::Stage::kReading;
    } else {
      const int reason = SSL_get_error(connection.ssl.get(), rc);
      if (reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE) {
        failed = true;  // a plain-HTTP or broken client: drop, never crash
      }
    }
    return;
  }

  if (connection.stage == Connection::Stage::kReading) {
    if (!readable) {
      return;
    }
    char buffer[16384];
    while (true) {
      const int got = SSL_read(connection.ssl.get(), buffer, sizeof(buffer));
      if (got > 0) {
        connection.input.append(buffer, static_cast<std::size_t>(got));
        // Refuse before buffering a body that cannot be accepted.
        std::size_t content_length = 0;
        bool seen = false;
        bool too_large = false;
        bool head_complete = false;
        if (!peek_content_length(connection.input, content_length, seen, too_large,
                                 head_complete)) {
          connection.output = http_response(
              error_response(400, "Bad Request", "the request head is not readable"));
          connection.stage = Connection::Stage::kWriting;
          return;
        }
        if (too_large) {
          connection.output = http_response(
              error_response(413, "Payload Too Large", "the body exceeds what the panel accepts"));
          connection.stage = Connection::Stage::kWriting;
          return;
        }
        if (!head_complete) {
          if (connection.input.size() > kMaxHeadBytes) {
            connection.output =
                http_response(error_response(400, "Bad Request", "the head exceeds the limit"));
            connection.stage = Connection::Stage::kWriting;
            return;
          }
          continue;
        }
        const std::size_t head_end = connection.input.find("\r\n\r\n");
        if (seen && connection.input.size() < head_end + 4 + content_length) {
          continue;  // the body is still on its way
        }
        handle_request(connection);
        return;
      }
      const int reason = SSL_get_error(connection.ssl.get(), got);
      if (reason == SSL_ERROR_WANT_READ || reason == SSL_ERROR_WANT_WRITE) {
        return;
      }
      failed = true;  // clean EOF or a protocol error: nothing more to read
      return;
    }
  }

  if (connection.stage == Connection::Stage::kWriting) {
    while (connection.sent < connection.output.size()) {
      const int put = SSL_write(connection.ssl.get(), connection.output.data() + connection.sent,
                                static_cast<int>(connection.output.size() - connection.sent));
      if (put > 0) {
        connection.sent += static_cast<std::size_t>(put);
        continue;
      }
      const int reason = SSL_get_error(connection.ssl.get(), put);
      if (reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE) {
        failed = true;
      }
      return;
    }
    SSL_shutdown(connection.ssl.get());
    failed = true;  // done: the answer is out, close the connection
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
    connection.output = http_response(error_response(413, "Payload Too Large", parse_error));
    connection.stage = Connection::Stage::kWriting;
    return;
  }
  if (status != HttpParseStatus::kOk) {
    connection.output = http_response(error_response(400, "Bad Request", parse_error));
    connection.stage = Connection::Stage::kWriting;
    return;
  }
  const HttpResponse response = dispatch(request);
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

std::string PanelServer::session_cookie(const HttpRequest& request) const {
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

std::string PanelServer::form_field(const HttpRequest& request, const char* name) const {
  bool ok = false;
  for (const auto& [field, value] : parse_form(request.body, ok)) {
    if (field == name) {
      return value;
    }
  }
  return {};
}

HttpResponse PanelServer::error_response(int status, const std::string& reason,
                                         const std::string& detail) {
  return simple_page(status, reason, reason, "<p>" + html_escape(detail) + "</p>", "");
}

HttpResponse PanelServer::login_page() {
  // One pre-session token at a time: the form echoes what the cookie set,
  // so a cross-site form cannot log the operator in against their will.
  std::string error;
  std::string bytes;
  if (!random_bytes(32, bytes, error)) {
    return error_response(500, "Internal Server Error", "the random source failed");
  }
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string token;
  token.reserve(64);
  for (const char byte : bytes) {
    const auto value = static_cast<unsigned int>(static_cast<unsigned char>(byte));
    token.push_back(kDigits[value / 16U]);
    token.push_back(kDigits[value % 16U]);
  }
  pending_login_token_ = token;
  pending_login_expires_ = callbacks_.now() + std::chrono::seconds(kLoginTokenSeconds);

  HttpResponse response = simple_page(
      200, "OK", "Sign in",
      "<form method=\"post\" action=\"/login\">"
      "<input type=\"hidden\" name=\"token\" value=\"" +
          token +
          "\"><label>Operator password<input type=\"password\" name=\"password\"></label>"
          "<input type=\"submit\" value=\"Sign in\"></form>",
      "");
  response.headers.emplace_back(
      "Set-Cookie", "gk_login=" + token + "; HttpOnly; SameSite=Strict; Secure; Path=/login");
  return response;
}

HttpResponse PanelServer::login_submit(const HttpRequest& request) {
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

  const OperatorCredential credential = database_->operator_credential(last_error_);
  std::string verify_error;
  if (!token_ok || !verify_operator_password(password, credential, verify_error)) {
    audit("panel.login", {{"outcome", "refused"}});
    return error_response(401, "Unauthorized", "the password or the login token is wrong");
  }

  SessionTokens tokens;
  std::string error;
  if (!sessions_.start(tokens, error)) {
    return error_response(500, "Internal Server Error", error);
  }
  audit("panel.login", {{"outcome", "accepted"}});
  HttpResponse response = redirect_to("/status", "");
  response.headers.emplace_back(
      "Set-Cookie", "gk_session=" + tokens.session + "; HttpOnly; SameSite=Strict; Secure; "
                                                  "Path=/; Max-Age=1800");
  response.headers.emplace_back(
      "Set-Cookie", "gk_login=; HttpOnly; SameSite=Strict; Secure; Path=/login; Max-Age=0");
  return response;
}

HttpResponse PanelServer::logout_submit(const HttpRequest& request) {
  (void)request;  // the form carries the CSRF token, checked by dispatch
  sessions_.end();
  audit("panel.logout", {});
  HttpResponse response = redirect_to("/login", "");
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
  body["session_open"] = sessions_.csrf_token() != "";
  return json_response(200, "OK", body.dump());
}

HttpResponse PanelServer::policy_page() {
  std::string error;
  const PolicyRow policy = database_->latest_policy(error);
  HttpResponse response = simple_page(
      200, "OK", "Policy",
      "<form method=\"post\" action=\"/policy\">"
      "<input type=\"hidden\" name=\"csrf\" value=\"" +
          sessions_.csrf_token() +
          "\"><textarea name=\"policy\" rows=\"16\" cols=\"80\">" + html_escape(policy.json) +
          "</textarea><input type=\"submit\" value=\"Apply\"></form>",
      sessions_.csrf_token());
  return response;
}

HttpResponse PanelServer::policy_submit(const HttpRequest& request) {
  const std::string policy_text = form_field(request, "policy");
  std::string parse_error;
  const auto policy = Policy::from_json(policy_text, parse_error);
  if (policy == nullptr) {
    audit("panel.policy_update", {{"outcome", "invalid"}});
    return error_response(400, "Bad Request", "the policy is not valid: " + parse_error);
  }
  std::error_code ec;
  write_file_atomic(options_.policy_source_path, policy_text, ec);
  if (ec) {
    audit("panel.policy_update", {{"outcome", "store failed"}});
    return error_response(500, "Internal Server Error",
                          "the policy source could not be written: " + ec.message());
  }
  std::string apply_error;
  if (callbacks_.on_policy_change == nullptr || !callbacks_.on_policy_change(apply_error)) {
    audit("panel.policy_update", {{"outcome", "refused"}});
    return error_response(409, "Conflict", "the service refused the policy: " + apply_error);
  }
  audit("panel.policy_update", {{"outcome", "applied"}});
  return simple_page(200, "OK", "Policy applied", "<p>The policy is in force.</p>",
                     sessions_.csrf_token());
}

HttpResponse PanelServer::counters_json() {
  std::string error;
  const std::vector<CounterRow> rows = database_->counters(error);
  json body = json::array();
  for (const CounterRow& row : rows) {
    body.push_back({{"day", row.day}, {"allow", row.allow}, {"deny", row.deny}, {"error", row.error}});
  }
  return json_response(200, "OK", body.dump());
}

HttpResponse PanelServer::audit_json() {
  json body = json::array();
  for (const std::string& line : audit_tail(options_.audit_path)) {
    // Each line is one audit record; the trail is named-field only by
    // construction, so nothing here needs redaction.
    body.push_back(json::parse(line, nullptr, false));
  }
  return json_response(200, "OK", body.dump());
}

HttpResponse PanelServer::dispatch(const HttpRequest& request) {
  const bool authenticated = sessions_.session_is_valid(session_cookie(request));

  if (request.target == "/login") {
    if (request.method == "GET") {
      return login_page();
    }
    if (request.method == "POST") {
      return login_submit(request);
    }
    return error_response(405, "Method Not Allowed", "login speaks GET and POST");
  }
  if (request.target == "/logout") {
    if (request.method != "POST") {
      return error_response(405, "Method Not Allowed", "logout speaks POST");
    }
    if (!authenticated) {
      return error_response(401, "Unauthorized", "the session is missing or expired");
    }
    if (!sessions_.csrf_is_valid(form_field(request, "csrf"))) {
      audit("panel.csrf_rejected", {{"route", "logout"}});
      return error_response(403, "Forbidden", "the CSRF token is missing or wrong");
    }
    return logout_submit(request);
  }
  if (request.target == "/status" || request.target == "/counters" || request.target == "/audit") {
    if (request.method != "GET" && request.method != "HEAD") {
      return error_response(405, "Method Not Allowed", "this route speaks GET");
    }
    if (!authenticated) {
      return error_response(401, "Unauthorized", "the session is missing or expired");
    }
    if (request.target == "/status") {
      return status_json();
    }
    if (request.target == "/counters") {
      return counters_json();
    }
    return audit_json();
  }
  if (request.target == "/policy") {
    if (request.method == "GET" || request.method == "HEAD") {
      if (!authenticated) {
        return error_response(401, "Unauthorized", "the session is missing or expired");
      }
      return policy_page();
    }
    if (request.method != "POST") {
      return error_response(405, "Method Not Allowed", "policy speaks GET and POST");
    }
    if (!authenticated) {
      return error_response(401, "Unauthorized", "the session is missing or expired");
    }
    if (!sessions_.csrf_is_valid(form_field(request, "csrf"))) {
      audit("panel.csrf_rejected", {{"route", "policy"}});
      return error_response(403, "Forbidden", "the CSRF token is missing or wrong");
    }
    return policy_submit(request);
  }
  return error_response(404, "Not Found", "no such route: " + request.target);
}

void PanelServer::audit(const std::string& event,
                        std::initializer_list<std::pair<const char*, const char*>> fields) {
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
  if (state_ == PanelState::kRunning) {
    audit("panel.stopped", {});
  }
  state_ = PanelState::kStopped;
  last_error_.clear();
  error.clear();
  return true;
}

PanelState PanelServer::state() const {
  return state_;
}

const std::string& PanelServer::last_error() const {
  return last_error_;
}

const std::string& PanelServer::bound() const {
  return bound_;
}

}  // namespace gatekeeper
