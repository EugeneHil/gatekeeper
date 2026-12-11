#include "fs_util.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>

namespace fs = std::filesystem;
using gatekeeper::write_file_atomic;

namespace {

std::string unique_dir_name() {
  auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
  return "gatekeeper-test-" + std::to_string(ticks);
}

std::string read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

}  // namespace

class FsUtilTest : public ::testing::Test {
 protected:
  void SetUp() override {
    root = fs::temp_directory_path() / unique_dir_name();
    std::error_code ec;
    fs::create_directories(root, ec);
    ASSERT_FALSE(ec) << ec.message();
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(root, ec);
  }
  fs::path root;
};

TEST_F(FsUtilTest, WritesNewFileAtomically) {
  const fs::path target = root / "out.rpz";
  std::error_code ec;
  write_file_atomic(target, "first", ec);
  ASSERT_FALSE(ec) << ec.message();
  EXPECT_EQ(read_file(target), "first");
  // Only the target exists: no temporary siblings left behind.
  EXPECT_EQ(std::distance(fs::directory_iterator(root), fs::directory_iterator()), 1);
}

TEST_F(FsUtilTest, ReplacesContentAtomicallyAndLeavesNoTempFile) {
  const fs::path target = root / "out.rpz";
  std::error_code ec;
  write_file_atomic(target, "first", ec);
  ASSERT_FALSE(ec) << ec.message();
  write_file_atomic(target, "second", ec);
  ASSERT_FALSE(ec) << ec.message();
  EXPECT_EQ(read_file(target), "second");
  EXPECT_EQ(std::distance(fs::directory_iterator(root), fs::directory_iterator()), 1);
}

TEST_F(FsUtilTest, ReportsErrorWhenParentPathIsAFile) {
  const fs::path blocker = root / "not-a-dir";
  {
    std::ofstream out(blocker);
    out << "x";
  }
  std::error_code ec;
  write_file_atomic(blocker / "out.rpz", "content", ec);
  EXPECT_TRUE(ec) << "expected a failure when the parent path is a regular file";
}

TEST_F(FsUtilTest, KeepsTargetContentWhenDirectoryRejectsWrites) {
#ifdef _WIN32
  // Windows enforces write access through ACLs and ignores the directory write
  // bit, so the failure this test induces on POSIX cannot be produced here.
  GTEST_SKIP() << "the POSIX read-only directory trick does not fail on Windows";
#else
  const fs::path target = root / "out.rpz";
  std::error_code ec;
  write_file_atomic(target, "keep-me", ec);
  ASSERT_FALSE(ec) << ec.message();

  // Drop write permission on the directory so the next temporary file cannot be created.
  const auto exec_only = fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec;
  fs::permissions(root, exec_only, ec);
  ASSERT_FALSE(ec) << ec.message();
  write_file_atomic(target, "new", ec);
  std::error_code restore_ec;
  fs::permissions(root, fs::perms::owner_all, restore_ec);  // Restore before teardown.
  EXPECT_FALSE(restore_ec) << restore_ec.message();
  EXPECT_TRUE(ec) << "expected a failure when the directory rejects writes";
  EXPECT_EQ(read_file(target), "keep-me");
#endif
}
