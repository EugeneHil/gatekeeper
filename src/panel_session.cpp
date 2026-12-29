#include "panel_session.hpp"

#include <openssl/crypto.h>

#include <array>

namespace gatekeeper {
namespace {

constexpr std::size_t kTokenBytes = 32;  // 256 bits, hex-encoded to 64 chars

[[nodiscard]] std::string to_hex(const std::string& bytes) {
  static constexpr std::array<char, 16> kDigits = {
      '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  };
  std::string hex;
  hex.reserve(bytes.size() * 2);
  for (const char c : bytes) {
    const auto value = static_cast<unsigned int>(static_cast<unsigned char>(c));
    hex.push_back(kDigits[value / 16U]);
    hex.push_back(kDigits[value % 16U]);
  }
  return hex;
}

// Constant-time equality for tokens: a byte-wise early exit would tell an
// attacker how much of a guessed token matched.
[[nodiscard]] bool tokens_equal(const std::string& left, const std::string& right) {
  if (left.size() != right.size()) {
    return false;
  }
  return CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

}  // namespace

SessionManager::SessionManager(std::function<std::chrono::steady_clock::time_point()> now)
    : now_(std::move(now)) {}

bool SessionManager::start(SessionTokens& tokens, std::string& error) {
  std::string session_bytes;
  std::string csrf_bytes;
  if (!random_bytes(kTokenBytes, session_bytes, error)) {
    return false;
  }
  if (!random_bytes(kTokenBytes, csrf_bytes, error)) {
    return false;
  }
  session_token_ = to_hex(session_bytes);
  csrf_token_ = to_hex(csrf_bytes);
  expires_at_ = now_() + kSessionLifetime;
  tokens.session = session_token_;
  tokens.csrf = csrf_token_;
  error.clear();
  return true;
}

bool SessionManager::end() {
  const bool was_open = !session_token_.empty();
  session_token_.clear();
  csrf_token_.clear();
  expires_at_ = {};
  return was_open;
}

bool SessionManager::session_is_valid(const std::string& session_token) const {
  return open_and_unexpired() && tokens_equal(session_token, session_token_);
}

std::string SessionManager::csrf_token() const {
  return open_and_unexpired() ? csrf_token_ : std::string();
}

bool SessionManager::csrf_is_valid(const std::string& csrf_token) const {
  return open_and_unexpired() && tokens_equal(csrf_token, csrf_token_);
}

bool SessionManager::open_and_unexpired() const {
  return !session_token_.empty() && now_() < expires_at_;
}

void LoginThrottle::register_failure(const std::string& source,
                                     std::chrono::steady_clock::time_point now) {
  if (source.empty()) {
    return;
  }
  Attempt& attempt = attempts_[source];
  if (attempt.locked_until > now) {
    // Already locked: the lockout runs from the failure that reached the
    // limit, not from whatever happens during the lock.
    return;
  }
  ++attempt.failures;
  if (attempt.failures >= kMaxFailures) {
    attempt.locked_until = now + kLockout;
    attempt.failures = 0;
  }
}

bool LoginThrottle::is_locked(const std::string& source,
                              std::chrono::steady_clock::time_point now) const {
  const auto found = attempts_.find(source);
  return found != attempts_.end() && found->second.locked_until > now;
}

std::chrono::seconds LoginThrottle::seconds_remaining(
    const std::string& source, std::chrono::steady_clock::time_point now) const {
  const auto found = attempts_.find(source);
  if (found == attempts_.end() || found->second.locked_until <= now) {
    return std::chrono::seconds(0);
  }
  const auto remaining = found->second.locked_until - now;
  return std::chrono::duration_cast<std::chrono::seconds>(remaining);
}

void LoginThrottle::reset(const std::string& source) {
  attempts_.erase(source);
}

}  // namespace gatekeeper
