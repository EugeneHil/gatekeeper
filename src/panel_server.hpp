#ifndef GATEKEEPER_PANEL_SERVER_HPP
#define GATEKEEPER_PANEL_SERVER_HPP

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "panel_http.hpp"
#include "panel_session.hpp"
#include "panel_tls.hpp"
#include "store.hpp"

namespace gatekeeper {

// The panel's options (ADR 0007, accepted 2026-12-27). The bind address is
// never a wildcard and never falls back: an absent interface is a start
// failure with a clear error. The state directory holds the panel
// certificate next to the database; nothing about sessions is persisted.
struct PanelOptions {
  std::string bind_address;  // an exact IPv4 address, e.g. 192.168.137.1
  int port = 9445;
  std::string state_dir;  // panel.crt and panel.key live here
  std::string database_path;
  std::string policy_source_path;  // operator edits are written here
  std::string peers_source_path;   // operator peer changes are written here; empty: no peers routes
  std::string audit_path;          // the audit trail of the service
};

// The panel's wiring: what an operator edit goes through (the service's
// validated activation path, via GatekeeperServer::poll), where the first
// password is announced, and what clock the sessions expire on.
struct PanelCallbacks {
  // Applies an operator policy edit; false with |error| when refused.
  std::function<bool(std::string&)> on_policy_change;
  // Applies an operator peers change the same way; false with |error| when
  // refused. The service's poll covers the policy and the peers in one tick.
  std::function<bool(std::string&)> on_peers_change;
  // Receives the generated password once, at first run. Empty: the password
  // goes to stderr.
  std::function<void(const std::string&)> on_provisioned_password;
  // The sessions' clock; the steady clock when empty.
  std::function<std::chrono::steady_clock::time_point()> now;
};

// The panel's password change requires at least this many characters.
constexpr std::size_t kMinPasswordLength = 12;

enum class PanelState : std::uint8_t { kStopped, kRunning, kFailed };

// The panel server (ADR 0007, points 1-4 and 6): HTTPS with the panel's own
// first-run certificate, a minimal HTTP/1.1 subset with fixed routes, one
// session at a time with CSRF tokens, the operator password as PBKDF2 in the
// store, and the log discipline of the audit trail - no query names, no
// client addresses beyond the bound address the operator configured.
//
// The server is poll-driven like the service and holds no threads: the
// daemon loop calls poll() on an interval (a few hundred milliseconds makes
// the panel responsive) and shutdown() on its way out. Connections are
// non-blocking TLS with a deadline, so a stalled client costs the
// connection, not the service.
class PanelServer {
 public:
  PanelServer(PanelOptions options, PanelCallbacks callbacks);
  ~PanelServer();

  PanelServer(const PanelServer&) = delete;
  PanelServer& operator=(const PanelServer&) = delete;

  // Opens the store, provisions the operator password when the store has
  // none, prepares the TLS material and binds the configured address.
  // False with |error| when any of that fails; the panel then stays down -
  // DNS is unaffected either way.
  bool start(std::string& error);

  // Advances the connections one step: accepts new ones, moves the TLS
  // handshakes, reads requests, writes answers, drops stalled ones. False
  // when something needs attention; |error| carries it and the panel keeps
  // running.
  bool poll(std::string& error);

  // Closes every connection and the listener. The store and the audit trail
  // are flushed; the resolver keeps serving.
  bool shutdown(std::string& error);

  [[nodiscard]] PanelState state() const;
  [[nodiscard]] std::string last_error() const;
  // The bound address as "address:port"; empty before start.
  [[nodiscard]] std::string bound() const;

 private:
  // One open TLS connection and its progress through request and answer.
  // Defined here so the vector's destructor sees a complete type.
  struct Connection {
#ifdef _WIN32
    using SocketFd = std::intptr_t;
#else
    using SocketFd = int;
#endif
    SocketFd fd = -1;
    struct SslDeleter {
      void operator()(SSL* ssl) const {
        if (ssl != nullptr) {
          SSL_free(ssl);
        }
      }
    };
    std::unique_ptr<SSL, SslDeleter> ssl;
    enum class Stage : std::uint8_t { kHandshake, kReading, kWriting } stage = Stage::kHandshake;
    std::string input;
    std::string output;
    std::size_t sent = 0;
    std::chrono::steady_clock::time_point deadline;
    std::string source;  // the peer address literal, for login throttling
  };

  // Closes the TLS layer and the socket of one connection. Best effort: a
  // half-open connection is dropped, not waited on.
  enum class ReadVerdict : std::uint8_t { kWaiting, kResponding, kFailed };

  // One stage of a connection's progress; each returns "drop the connection".
  [[nodiscard]] static bool drive_handshake(Connection& connection);
  [[nodiscard]] bool drive_reading(Connection& connection, bool readable);
  [[nodiscard]] static bool drive_writing(Connection& connection);
  // Decides what the accumulated input means: wait for more, answer now, or
  // give up on the connection.
  [[nodiscard]] ReadVerdict consume_input(Connection& connection);
  static void close_connection(Connection& connection);
  bool provision_operator_password(std::string& error);
  bool bind_listener(std::string& error);
  void accept_new_connections();
  void drive_connection(Connection& connection, bool readable, bool writable, bool& failed);
  void drop_connection(std::size_t index);
  void handle_request(Connection& connection);
  HttpResponse dispatch(const HttpRequest& request, const std::string& source);
  // The route handlers. They assume the session checks have passed.
  HttpResponse login_page();
  HttpResponse login_submit(const HttpRequest& request, const std::string& source);
  HttpResponse logout_submit(const HttpRequest& request);
  HttpResponse get_route(const HttpRequest& request);
  HttpResponse post_route(const HttpRequest& request);
  HttpResponse password_page();
  HttpResponse password_submit(const HttpRequest& request);
  HttpResponse status_json();
  HttpResponse policy_page();
  HttpResponse policy_submit(const HttpRequest& request);
  HttpResponse peers_page();
  HttpResponse peers_enroll(const HttpRequest& request);
  HttpResponse peers_withdraw(const HttpRequest& request);
  [[nodiscard]] HttpResponse counters_json() const;
  [[nodiscard]] HttpResponse audit_json() const;
  // Helpers shared by the handlers.
  // The peers source text for |entries|: an address and its policy document,
  // empty for "the active policy". Sorted by address.
  [[nodiscard]] static std::string peers_source_json(
      const std::vector<std::pair<std::string, std::string>>& entries);
  // Writes the peers source and applies it through the validated path; the
  // answer is the confirmation page on acceptance, 409 with the detail when
  // the service refuses. Audits panel.peers_update with |action|.
  HttpResponse apply_peers_change(const std::string& source, const char* action);
  // Helpers shared by the handlers.
  [[nodiscard]] static std::string session_cookie(const HttpRequest& request);
  [[nodiscard]] static std::string form_field(const HttpRequest& request, const char* name);
  static HttpResponse error_response(int status, const std::string& detail);
  void audit(const std::string& event,
             std::initializer_list<std::pair<const char*, const char*>> fields) const;

  PanelOptions options_;
  PanelCallbacks callbacks_;
  // start()/poll()/stop() run on different threads of the service loop, so
  // the visible state travels under this mutex.
  mutable std::mutex state_mutex_;
  PanelState state_ = PanelState::kStopped;
  std::string last_error_;
  std::string bound_;

  std::shared_ptr<PolicyDatabase> database_;
  PanelTlsContext tls_;
  SessionManager sessions_;
  LoginThrottle login_throttle_;
  std::string pending_login_token_;
  std::chrono::steady_clock::time_point pending_login_expires_;

  // The listener and the open connections; the daemon's thread is the only
  // one that touches them.
  std::intptr_t listener_ = -1;
  std::vector<std::unique_ptr<Connection>> connections_;
};

}  // namespace gatekeeper

#endif  // GATEKEEPER_PANEL_SERVER_HPP
