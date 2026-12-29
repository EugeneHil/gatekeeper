#include "panel_tls.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cerrno>
#include <cstdio>
#include <filesystem>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;

namespace gatekeeper {
namespace {

constexpr int kRsaBits = 2048;
constexpr int kValidityDays = 3653;  // ten years, plus leap days
constexpr int kSerialBytes = 16;

struct X509Deleter {
  void operator()(X509* certificate) const { X509_free(certificate); }
};
struct EvpKeyDeleter {
  void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct BioDeleter {
  void operator()(BIO* bio) const { BIO_free(bio); }
};
struct BignumDeleter {
  void operator()(BIGNUM* value) const { BN_free(value); }
};

using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using EvpKeyPtr = std::unique_ptr<EVP_PKEY, EvpKeyDeleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using BignumPtr = std::unique_ptr<BIGNUM, BignumDeleter>;

}  // namespace

bool PanelTlsContext::prepare(const std::string& state_dir, std::string& error) {
  state_dir_ = state_dir;
  certificate_path_ = state_dir_ + "/panel.crt";
  key_path_ = state_dir_ + "/panel.key";

  std::error_code ec;
  const bool certificate_exists = fs::exists(certificate_path_, ec);
  const bool key_exists = fs::exists(key_path_, ec);
  if ((!certificate_exists || !key_exists) && !generate_pair(error)) {
    return false;
  }
  return build_server_context(error);
}

bool PanelTlsContext::generate_pair(std::string& error) {
  BignumPtr serial(BN_new());
  if (serial == nullptr) {
    error = "the panel certificate serial could not be allocated";
    return false;
  }
  std::string serial_bytes(kSerialBytes, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char*>(serial_bytes.data()), kSerialBytes) != 1) {
    error = "the panel certificate serial could not be generated";
    return false;
  }
  BN_bin2bn(reinterpret_cast<const unsigned char*>(serial_bytes.data()), kSerialBytes,
            serial.get());

  EvpKeyPtr key(EVP_RSA_gen(kRsaBits));
  if (key == nullptr) {
    error = "the panel RSA key could not be generated";
    return false;
  }

  X509Ptr certificate(X509_new());
  if (certificate == nullptr) {
    error = "the panel certificate could not be allocated";
    return false;
  }
  X509_set_version(certificate.get(), 2);  // version 3, zero-based
  ASN1_INTEGER* serial_asn1 = BN_to_ASN1_INTEGER(serial.get(), nullptr);
  if (serial_asn1 == nullptr || X509_set_serialNumber(certificate.get(), serial_asn1) != 1) {
    ASN1_INTEGER_free(serial_asn1);
    error = "the panel certificate serial could not be set";
    return false;
  }
  ASN1_INTEGER_free(serial_asn1);
  if (X509_gmtime_adj(X509_getm_notBefore(certificate.get()), 0) == nullptr ||
      X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 60L * 60 * 24 * kValidityDays) ==
          nullptr) {
    error = "the panel certificate validity could not be set";
    return false;
  }
  X509_NAME* subject = X509_get_subject_name(certificate.get());
  if (X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                 reinterpret_cast<const unsigned char*>("gatekeeper.panel"), -1, -1,
                                 0) != 1 ||
      X509_set_issuer_name(certificate.get(), subject) != 1 ||
      X509_set_pubkey(certificate.get(), key.get()) != 1) {
    error = "the panel certificate could not be filled in";
    return false;
  }
  if (X509_sign(certificate.get(), key.get(), EVP_sha256()) == 0) {
    error = "the panel certificate could not be signed";
    return false;
  }

  BioPtr certificate_out(BIO_new_file(certificate_path_.c_str(), "w"));
  if (certificate_out == nullptr ||
      PEM_write_bio_X509(certificate_out.get(), certificate.get()) != 1) {
    error = "the panel certificate could not be written to " + certificate_path_;
    return false;
  }
  BioPtr key_out(BIO_new_file(key_path_.c_str(), "w"));
  if (key_out == nullptr || PEM_write_bio_PrivateKey(key_out.get(), key.get(), nullptr, nullptr, 0,
                                                     nullptr, nullptr) != 1) {
    error = "the panel key could not be written to " + key_path_;
    return false;
  }
#ifndef _WIN32
  // The private key stays readable by the owner only; the panel runs as the
  // service account. Windows restricts through ACLs, which the file APIs do
  // not reach from here - the state directory is the service's own.
  ::chmod(key_path_.c_str(), 0600);
#endif
  error.clear();
  return true;
}

bool PanelTlsContext::build_server_context(std::string& error) {
  server_context_.reset(SSL_CTX_new(TLS_server_method()));
  if (server_context_ == nullptr) {
    error = "the panel TLS context could not be created";
    return false;
  }
  SSL_CTX_set_min_proto_version(server_context_.get(), TLS1_2_VERSION);
  if (SSL_CTX_use_certificate_chain_file(server_context_.get(), certificate_path_.c_str()) != 1) {
    error = "the panel certificate could not be loaded from " + certificate_path_;
    server_context_.reset();
    return false;
  }
  if (SSL_CTX_use_PrivateKey_file(server_context_.get(), key_path_.c_str(), SSL_FILETYPE_PEM) !=
          1 ||
      SSL_CTX_check_private_key(server_context_.get()) != 1) {
    error = "the panel key could not be loaded from " + key_path_;
    server_context_.reset();
    return false;
  }
  error.clear();
  return true;
}

bool PanelTlsContext::load_pair(std::string& error) { return build_server_context(error); }

}  // namespace gatekeeper
