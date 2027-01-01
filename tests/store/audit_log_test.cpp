#include "audit_log.hpp"

#include <nlohmann/json.hpp>

using json = nlohmann::json;

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <regex>
#include <streambuf>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using gatekeeper::AuditLog;

namespace {

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

}  // namespace

TEST(AuditLogTest, AppendsOneLinePerEventWithUtcTimestamps) {
  const fs::path path = fs::temp_directory_path() / "gatekeeper-audit-test.jsonl";
  std::error_code ec;
  fs::remove(path, ec);
  AuditLog log(path.string());
  ASSERT_TRUE(log.record("policy.activated", {{"version", "3"}}, ec)) << ec.message();
  ASSERT_TRUE(log.record("resolver.recovered", {{"reason", "control channel deaf"}}, ec))
      << ec.message();

  const std::string content = read_file(path);
  const auto first_end = content.find('\n');
  ASSERT_NE(first_end, std::string::npos);
  const std::string first = content.substr(0, first_end);
  const std::string second = content.substr(first_end + 1);
  // One JSON object per line, event first, fields after, timestamp inside.
  EXPECT_NE(first.find("\"event\":\"policy.activated\""), std::string::npos) << first;
  EXPECT_NE(first.find("\"version\":\"3\""), std::string::npos) << first;
  EXPECT_TRUE(std::regex_match(nlohmann::json::parse(first).at("at").get<std::string>(),
                               std::regex(R"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")))
      << first;
  EXPECT_NE(second.find("\"event\":\"resolver.recovered\""), std::string::npos) << second;
  std::error_code remove_ec;
  fs::remove(path, remove_ec);
}

TEST(AuditLogTest, FieldsAreEscapedLikeJsonRequires) {
  const fs::path path = fs::temp_directory_path() / "gatekeeper-audit-escape-test.jsonl";
  std::error_code ec;
  fs::remove(path, ec);
  AuditLog log(path.string());
  ASSERT_TRUE(
      log.record("test.quotes", {{"detail", "a \"quoted\" \\\\ value"}, {"other", "x"}}, ec))
      << ec.message();
  const std::string content = read_file(path);
  EXPECT_NE(content.find(R"(\"quoted\")"), std::string::npos) << content;
  const json parsed = json::parse(content, nullptr, false);
  ASSERT_TRUE(parsed.is_object()) << content;
  EXPECT_EQ(parsed["detail"], "a \"quoted\" \\\\ value");
  EXPECT_EQ(parsed["other"], "x");
  EXPECT_EQ(content.find("\n"), content.size() - 1) << "exactly one line: " << content;
  std::error_code remove_ec;
  fs::remove(path, remove_ec);
}

TEST(AuditLogTest, ValuesThatLookLikeQueryNamesAreNotTheLogsBusiness) {
  // The audit trail records events and their fields. It has no field for query
  // names or client addresses, and nothing free-form beyond the named fields:
  // privacy by construction, not by redaction (plan GK-4, R5 of ADR 0002).
  const fs::path path = fs::temp_directory_path() / "gatekeeper-audit-privacy-test.jsonl";
  std::error_code ec;
  fs::remove(path, ec);
  AuditLog log(path.string());
  ASSERT_TRUE(
      log.record("policy.rejected", {{"reason", "invalid rule"}, {"domain", "evil.example"}}, ec))
      << ec.message();
  const std::string content = read_file(path);
  // A caller may name a domain as a field - policy domains are configuration,
  // not queries. The component offers no free-text message field at all.
  EXPECT_NE(content.find("\"domain\":\"evil.example\""), std::string::npos) << content;
  EXPECT_EQ(content.find("message"), std::string::npos) << content;
  std::error_code remove_ec;
  fs::remove(path, remove_ec);
}

TEST(AuditLogTest, FailuresAreReportedNotSilent) {
  AuditLog log("/no/such/directory/audit.jsonl");
  std::error_code ec;
  EXPECT_FALSE(log.record("policy.activated", {}, ec));
  EXPECT_NE(ec, std::error_code{});
}
