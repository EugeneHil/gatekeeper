#include "rpz_render.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

#include "policy.hpp"

namespace fs = std::filesystem;
using gatekeeper::Policy;
using gatekeeper::rpz_zone;
using gatekeeper::rpz_zone_body;
using gatekeeper::RpzFiles;
using gatekeeper::RpzOptions;
using gatekeeper::RuleAction;
using gatekeeper::unbound_rpz_conf_fragment;
using gatekeeper::write_rpz_files;

namespace {

std::string unique_dir_name() {
  auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
  return "gatekeeper-rpz-test-" + std::to_string(ticks);
}

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::shared_ptr<const Policy> make_policy(const std::string& json) {
  std::string error;
  auto policy = Policy::from_json(json, error);
  if (!policy) {
    ADD_FAILURE() << "policy unexpectedly rejected: " << error;
    return nullptr;
  }
  return policy;
}

}  // namespace

class RpzRenderTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() / unique_dir_name();
    std::error_code ec;
    fs::create_directories(dir, ec);
    ASSERT_FALSE(ec) << ec.message();
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  fs::path dir;
};

TEST_F(RpzRenderTest, ZoneBodyHasOneRecordPerRuleOfTheRequestedAction) {
  auto policy = make_policy(R"({"version":1,"rules":[)"
                            R"({"domain":"z.example.test","action":"block"},)"
                            R"({"domain":"example.test","action":"block"},)"
                            R"({"domain":"safe.example.test","action":"allow"}]})");
  const std::string blocks = rpz_zone_body(*policy, RuleAction::kBlock);
  EXPECT_NE(blocks.find("example.test. 60 IN CNAME .\n"), std::string::npos);
  EXPECT_NE(blocks.find("z.example.test. 60 IN CNAME .\n"), std::string::npos);
  EXPECT_EQ(blocks.find("safe.example.test"), std::string::npos);
  // Sorted, so the parent domain is rendered before its subdomain.
  EXPECT_LT(blocks.find("example.test."), blocks.find("z.example.test."));

  const std::string exceptions = rpz_zone_body(*policy, RuleAction::kAllow);
  EXPECT_NE(exceptions.find("safe.example.test. 60 IN CNAME rpz-passthru.\n"), std::string::npos);
  EXPECT_EQ(exceptions.find("example.test. 60 IN CNAME ."), std::string::npos);
}

TEST_F(RpzRenderTest, ZoneBodyIsEmptyForAMissingAction) {
  auto policy =
      make_policy(R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})");
  EXPECT_EQ(rpz_zone_body(*policy, RuleAction::kAllow), "");
}

TEST_F(RpzRenderTest, ZoneFileHasOriginTtlAndSoa) {
  auto policy =
      make_policy(R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})");
  RpzOptions options;
  options.serial = 2026121101;
  const std::string zone = rpz_zone(*policy, RuleAction::kBlock, options);
  EXPECT_NE(zone.find("$ORIGIN rpz.gatekeeper.invalid.\n"), std::string::npos);
  EXPECT_NE(zone.find("$TTL 60\n"), std::string::npos);
  EXPECT_NE(zone.find("2026121101"), std::string::npos);
  EXPECT_NE(zone.find(" IN SOA "), std::string::npos);
}

TEST_F(RpzRenderTest, WriteRpzFilesProducesBothFiles) {
  auto policy = make_policy(R"({"version":1,"rules":[)"
                            R"({"domain":"example.test","action":"block"},)"
                            R"({"domain":"safe.example.test","action":"allow"}]})");
  RpzFiles files{(dir / "exceptions.rpz").string(), (dir / "blocks.rpz").string()};
  RpzOptions options;
  std::string error;
  ASSERT_TRUE(write_rpz_files(*policy, files, options, error)) << error;
  EXPECT_TRUE(error.empty());
  EXPECT_EQ(read_file(files.exceptions), rpz_zone(*policy, RuleAction::kAllow, options));
  EXPECT_EQ(read_file(files.blocks), rpz_zone(*policy, RuleAction::kBlock, options));
  EXPECT_EQ(std::distance(fs::directory_iterator(dir), fs::directory_iterator()), 2);
}

TEST_F(RpzRenderTest, WriteRpzFilesRollsBackWhenTheSecondFileFails) {
  auto policy =
      make_policy(R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})");
  RpzOptions options;
  std::string error;
  // First run: the blocks directory does not exist, so the second write fails.
  RpzFiles missing_blocks{(dir / "exceptions.rpz").string(),
                          (dir / "blocked" / "blocks.rpz").string()};
  ASSERT_FALSE(write_rpz_files(*policy, missing_blocks, options, error));
  EXPECT_FALSE(error.empty());
  // The exceptions file was written first, then rolled back: no file remains.
  EXPECT_FALSE(fs::exists(missing_blocks.exceptions));

  // Pre-existing files: a failed second write restores the first file's content.
  const fs::path existing_exceptions = dir / "kept.rpz";
  RpzFiles good{existing_exceptions.string(), (dir / "good-blocks.rpz").string()};
  ASSERT_TRUE(write_rpz_files(*policy, good, options, error)) << error;
  const std::string previous = read_file(existing_exceptions);
  ASSERT_FALSE(previous.empty());

  const fs::path blocker = dir / "not-a-dir";
  {
    std::ofstream out(blocker);
    out << "x";
  }
  RpzFiles files2{existing_exceptions.string(), (blocker / "blocks.rpz").string()};

  auto updated = make_policy(R"({"version":1,"rules":[)"
                             R"({"domain":"example.test","action":"block"},)"
                             R"({"domain":"changed.example.test","action":"allow"}]})");
  EXPECT_FALSE(write_rpz_files(*updated, files2, options, error));
  EXPECT_FALSE(error.empty());
  EXPECT_EQ(read_file(existing_exceptions), previous);
}

TEST_F(RpzRenderTest, UnboundFragmentListsExceptionsBeforeBlocks) {
  RpzFiles files{"path/to/exceptions.rpz", "path/to/blocks.rpz"};
  const std::string fragment = unbound_rpz_conf_fragment(files, "rpz.gatekeeper.invalid.");
  const auto exceptions_at = fragment.find("path/to/exceptions.rpz");
  const auto blocks_at = fragment.find("path/to/blocks.rpz");
  ASSERT_NE(exceptions_at, std::string::npos);
  ASSERT_NE(blocks_at, std::string::npos);
  EXPECT_LT(exceptions_at, blocks_at);
  EXPECT_NE(fragment.find("rpz.gatekeeper.invalid."), std::string::npos);
  // The fragment selects the respip module RPZ needs.
  EXPECT_NE(fragment.find("respip"), std::string::npos);
}
