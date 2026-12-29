#ifndef GATEKEEPER_PANEL_SESSION_HPP
#define GATEKEEPER_PANEL_SESSION_HPP

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

#include "panel_password.hpp"

namespace gatekeeper {

// The panel's session discipline (ADR 0007, accepted 2026-12-27): one session
// at a time for the one-admin pilot, a 256-bit random token in memory, a
// per-session CSRF token checked on every state-changing request. Nothing
// about the session lands on disk; a restart ends it. Expiry runs on the
// injected clock so tests can drive it; the lifetime is half an hour.
constexpr std::chrono::seconds kSessionLifetime{1800};

// The tokens one session carries: the cookie's session token and the CSRF
// token the forms echo back.
struct SessionTokens {
  std::string session;
  std::string csrf;
};

class SessionManager {
 public:
  // |now| supplies the current time; the default reads the steady clock.
  explicit SessionManager(
      std::function<std::chrono::steady_clock::time_point()> now = std::chrono::steady_clock::now);

  SessionManager(const SessionManager&) = delete;
  SessionManager& operator=(const SessionManager&) = delete;

  // Creates the session, replacing any existing one. The tokens are hex
  // strings. False with |error| when the random source fails.
  bool start(SessionTokens& tokens, std::string& error);

  // Ends the session. True when there was one to end.
  bool end();

  // Moves the expiry clock; the sessions are empty at wiring time, so this
  // is only for a host that injects its clock after construction.
  void set_clock(std::function<std::chrono::steady_clock::time_point()> now) {
    now_ = std::move(now);
  }

  // True when |session_token| is the open, unexpired session's token.
  [[nodiscard]] bool session_is_valid(const std::string& session_token) const;

  // The CSRF token of the open session; empty when none is open.
  [[nodiscard]] std::string csrf_token() const;

  // True when |csrf_token| matches the open, unexpired session's token.
  [[nodiscard]] bool csrf_is_valid(const std::string& csrf_token) const;

 private:
  // True when the open session exists and the clock has not passed it.
  [[nodiscard]] bool open_and_unexpired() const;

  std::function<std::chrono::steady_clock::time_point()> now_;
  std::string session_token_;
  std::string csrf_token_;
  std::chrono::steady_clock::time_point expires_at_;
};

}  // namespace gatekeeper

#endif  // GATEKEEPER_PANEL_SESSION_HPP
