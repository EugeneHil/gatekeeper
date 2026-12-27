#include "panel_password.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace gatekeeper {
namespace {

// Computes PKCS5_PBKDF2_HMAC with SHA-256. |ok| is false when OpenSSL fails
// and the result is then empty; the callers phrase the error themselves.
std::string pbkdf2_sha256(const std::string& password, const std::string& salt, int iterations,
                          std::size_t out_size, bool& ok) {
  std::string out(out_size, '\0');
  const int rc =
      PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                        reinterpret_cast<const unsigned char*>(salt.data()),
                        static_cast<int>(salt.size()), iterations, EVP_sha256(),
                        static_cast<int>(out_size), reinterpret_cast<unsigned char*>(out.data()));
  ok = rc == 1;
  if (!ok) {
    return {};
  }
  return out;
}

}  // namespace

bool random_bytes(std::size_t count, std::string& out, std::string& error) {
  out.assign(count, '\0');
  if (count > 0 &&
      RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), static_cast<int>(count)) != 1) {
    error = "the random source failed";
    out.clear();
    return false;
  }
  error.clear();
  return true;
}

bool hash_operator_password(const std::string& password, int iterations,
                            OperatorCredential& credential, std::string& error) {
  if (!random_bytes(kOperatorSaltBytes, credential.salt, error)) {
    return false;
  }
  bool ok = false;
  credential.hash = pbkdf2_sha256(password, credential.salt, iterations, kOperatorHashBytes, ok);
  if (!ok) {
    error = "the password hash could not be computed";
    return false;
  }
  credential.iterations = iterations;
  error.clear();
  return true;
}

bool verify_operator_password(const std::string& password, const OperatorCredential& credential,
                              std::string& error) {
  if (credential.salt.empty()) {
    error = "the stored salt is missing; the credential cannot be verified";
    return false;
  }
  if (credential.iterations <= 0) {
    error = "the stored iteration count is not positive; the credential cannot be verified";
    return false;
  }
  if (credential.hash.size() != kOperatorHashBytes) {
    error = "the stored hash has an unexpected shape; the credential cannot be verified";
    return false;
  }
  bool ok = false;
  const std::string computed = pbkdf2_sha256(
      password, credential.salt, static_cast<int>(credential.iterations), kOperatorHashBytes, ok);
  if (!ok) {
    error = "the password hash could not be computed";
    return false;
  }
  error.clear();
  // Constant time: a byte-wise early exit would leak how much of the hash
  // matched. CRYPTO_memcmp returns 0 only on full equality.
  return CRYPTO_memcmp(computed.data(), credential.hash.data(), kOperatorHashBytes) == 0;
}

}  // namespace gatekeeper
