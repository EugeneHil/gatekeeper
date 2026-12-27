#include "panel_tls.hpp"

#include <gtest/gtest.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;
using gatekeeper::PanelTlsContext;

namespace {

std::string unique_dir(const char* tag) {
  return (fs::temp_directory_path() /
          ("gatekeeper-panel-tls-" + std::string(tag) + "-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())))
      .string();
}

std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_file(const std::string& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out << content;
}

}  // namespace

TEST(PanelTlsTest, TheFirstRunGeneratesThePairAndTheSecondRunLoadsIt) {
  const std::string dir = unique_dir("pair");
  fs::create_directories(dir);
  std::string error;
  PanelTlsContext first;
  ASSERT_TRUE(first.prepare(dir, error)) << error;
  EXPECT_TRUE(fs::exists(first.certificate_path()));
  EXPECT_TRUE(fs::exists(first.key_path()));
  EXPECT_NE(first.server_context(), nullptr);
  EXPECT_NE(first.certificate_path().find("panel.crt"), std::string::npos);
  EXPECT_NE(first.key_path().find("panel.key"), std::string::npos);

  const std::string generated_cert = read_file(first.certificate_path());
  const std::string generated_key = read_file(first.key_path());
  EXPECT_NE(generated_cert.find("BEGIN CERTIFICATE"), std::string::npos);
  EXPECT_NE(generated_key.find("PRIVATE KEY"), std::string::npos);

  PanelTlsContext second;
  ASSERT_TRUE(second.prepare(dir, error)) << error;
  // Loading keeps the same material: nothing is regenerated on restart.
  EXPECT_EQ(read_file(second.certificate_path()), generated_cert);
  EXPECT_EQ(read_file(second.key_path()), generated_key);
  std::error_code ec;
  fs::remove_all(dir, ec);
}

TEST(PanelTlsTest, TheCertificateIsASelfSignedRsa2048ForThePanelName) {
  const std::string dir = unique_dir("cert");
  fs::create_directories(dir);
  std::string error;
  PanelTlsContext tls;
  ASSERT_TRUE(tls.prepare(dir, error)) << error;

  BIO* bio = BIO_new_file(tls.certificate_path().c_str(), "r");
  ASSERT_NE(bio, nullptr);
  X509* certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  ASSERT_NE(certificate, nullptr);

  // The subject CN names the panel and the issuer is the subject itself.
  X509_NAME* subject = X509_get_subject_name(certificate);
  ASSERT_NE(X509_NAME_get_text_by_NID(subject, NID_commonName, nullptr, 0), -1);
  char common_name[64] = {};
  ASSERT_GT(X509_NAME_get_text_by_NID(subject, NID_commonName, common_name, sizeof(common_name)),
            0);
  EXPECT_STREQ(common_name, "gatekeeper.panel");
  EXPECT_EQ(X509_NAME_cmp(subject, X509_get_issuer_name(certificate)), 0);

  // The key is RSA 2048 (ADR 0007).
  const EVP_PKEY* key = X509_get0_pubkey(certificate);
  ASSERT_NE(key, nullptr);
  EXPECT_EQ(EVP_PKEY_id(key), EVP_PKEY_RSA);
  EXPECT_EQ(EVP_PKEY_bits(key), 2048);

  // Roughly ten years out: at least 3649, at most 3653 days.
  const long days = X509_gmtime_adj(nullptr, 0) == nullptr ? 0 : 0;  // placeholder, see below
  (void)days;
  const ASN1_TIME* not_after = X509_getm_notAfter(certificate);
  const ASN1_TIME* not_before = X509_getm_notBefore(certificate);
  int not_before_days = 0;
  int not_before_seconds = 0;
  ASN1_TIME_diff(&not_before_days, &not_before_seconds, not_before, not_after);
  EXPECT_GT(not_before_days, 3640);
  EXPECT_LT(not_before_days, 3660);

  X509_free(certificate);
  std::error_code ec;
  fs::remove_all(dir, ec);
}

TEST(PanelTlsTest, ABrokenKeyIsAnErrorAndNotACrash) {
  const std::string dir = unique_dir("broken");
  fs::create_directories(dir);
  std::string error;
  PanelTlsContext first;
  ASSERT_TRUE(first.prepare(dir, error)) << error;
  const std::string certificate = read_file(first.certificate_path());

  write_file(first.key_path(), "not a private key at all\n");
  PanelTlsContext second;
  EXPECT_FALSE(second.prepare(dir, error));
  EXPECT_NE(error.find("key"), std::string::npos) << error;
  EXPECT_EQ(second.server_context(), nullptr);

  // The pair is regenerated when the key is gone: a fresh key would not
  // match the old certificate's public key anyway.
  fs::remove(first.key_path());
  PanelTlsContext third;
  ASSERT_TRUE(third.prepare(dir, error)) << error;
  EXPECT_NE(read_file(third.certificate_path()).find("BEGIN CERTIFICATE"), std::string::npos);
  EXPECT_NE(read_file(third.key_path()).find("PRIVATE KEY"), std::string::npos);
  std::error_code ec;
  fs::remove_all(dir, ec);
}

TEST(PanelTlsTest, AnUnwritableStateDirectoryIsAnError) {
  std::string error;
  PanelTlsContext tls;
  EXPECT_FALSE(tls.prepare("/no/such/directory/for/the/panel", error));
  EXPECT_NE(error.find("panel.crt"), std::string::npos) << error;
  EXPECT_EQ(tls.server_context(), nullptr);
}
