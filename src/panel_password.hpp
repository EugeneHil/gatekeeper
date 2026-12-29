#ifndef GATEKEEPER_PANEL_PASSWORD_HPP
#define GATEKEEPER_PANEL_PASSWORD_HPP

#include <cstddef>
#include <string>

#include "store.hpp"

namespace gatekeeper {

// The panel's operator password discipline (ADR 0007, accepted 2026-12-27):
// one shared operator password, stored as PBKDF2-HMAC-SHA256 over a
// per-install random salt. No plaintext password is written anywhere; the
// hash comparison is constant time. The iteration count is the accepted
// record's 200 000; tests use smaller values to stay quick. The record
// carries the salt, the iteration count and the hash together, the same
// shape the store persists.
constexpr int kOperatorPbkdf2Iterations = 200000;
constexpr std::size_t kOperatorSaltBytes = 16;
constexpr std::size_t kOperatorHashBytes = 32;  // SHA-256 output size

// |count| bytes from the cryptographically secure random source.
bool random_bytes(std::size_t count, std::string& out, std::string& error);

// Hashes |password| with a fresh random salt into |credential|. False with
// |error| when the randomness source fails.
bool hash_operator_password(const std::string& password, int iterations,
                            OperatorCredential& credential, std::string& error);

// Verifies |password| against a stored record. A mismatch is false without
// an error; a record of the wrong shape or a nonpositive iteration count is
// false with |error| saying what cannot be verified.
bool verify_operator_password(const std::string& password, const OperatorCredential& credential,
                              std::string& error);

}  // namespace gatekeeper

#endif  // GATEKEEPER_PANEL_PASSWORD_HPP
