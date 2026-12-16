#include "policy_store.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

namespace fs = std::filesystem;
using gatekeeper::Decision;
using gatekeeper::PolicyStore;

namespace {

std::string unique_dir_name() {
  auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
  return "gatekeeper-store-test-" + std::to_string(ticks);
}

void write_file(const fs::path& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary);
  out << content;
}

const char* kValidPolicy = R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})";
const char* kInvalidPolicy = R"({"version":1,"rules":[{"action":"block"}]})";

}  // namespace

class PolicyStoreTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir = fs::temp_directory_path() / unique_dir_name();
    std::error_code ec;
    fs::create_directories(dir, ec);
    ASSERT_FALSE(ec) << ec.message();
    source = dir / "policy.json";
    write_file(source, kValidPolicy);
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
  fs::path dir;
  fs::path source;
};

TEST_F(PolicyStoreTest, LoadsPolicyAndDecides) {
  PolicyStore store(source.string());
  std::string error;
  ASSERT_TRUE(store.load(error)) << error;
  EXPECT_EQ(store.current()->decide("example.test"), Decision::kBlock);
  EXPECT_EQ(store.current()->decide("unrelated.test"), Decision::kUnmatched);
  EXPECT_TRUE(store.last_error().empty());
}

TEST_F(PolicyStoreTest, LoadFailsBeforeFirstSuccessAndCurrentStaysNull) {
  write_file(source, kInvalidPolicy);
  PolicyStore store(source.string());
  std::string error;
  EXPECT_FALSE(store.load(error));
  EXPECT_FALSE(error.empty());
  EXPECT_EQ(store.current(), nullptr);
  EXPECT_EQ(store.last_error(), error);
}

TEST_F(PolicyStoreTest, RetainsLastValidPolicyWhenReloadIsInvalid) {
  PolicyStore store(source.string());
  std::string error;
  ASSERT_TRUE(store.load(error)) << error;
  const auto* first = store.current().get();

  write_file(source, kInvalidPolicy);
  EXPECT_FALSE(store.load(error));
  EXPECT_FALSE(error.empty());
  // Same object retained: the last valid policy stays active.
  EXPECT_EQ(store.current().get(), first);
  EXPECT_EQ(store.current()->decide("example.test"), Decision::kBlock);
  EXPECT_EQ(store.last_error(), error);

  // Recovery: fixing the file makes the next load succeed again.
  write_file(source, kValidPolicy);
  ASSERT_TRUE(store.load(error)) << error;
  EXPECT_TRUE(store.last_error().empty());
}

TEST_F(PolicyStoreTest, RetainsLastValidPolicyWhenFileDisappears) {
  PolicyStore store(source.string());
  std::string error;
  ASSERT_TRUE(store.load(error)) << error;

  std::error_code ec;
  fs::remove(source, ec);
  ASSERT_FALSE(ec) << ec.message();
  EXPECT_FALSE(store.load(error));
  EXPECT_FALSE(error.empty());
  EXPECT_NE(store.current(), nullptr);
  EXPECT_EQ(store.current()->decide("example.test"), Decision::kBlock);
}
