#include "fs_util.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <string>

namespace gatekeeper {
namespace {

std::string temporary_name(const std::filesystem::path& target) {
  static std::atomic<std::uint64_t> counter{0};
  const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
  return target.filename().string() + ".tmp-" + std::to_string(ticks) + "-" +
         std::to_string(counter.fetch_add(1));
}

}  // namespace

void write_file_atomic(const std::filesystem::path& target, std::string_view content,
                       std::error_code& ec) {
  ec.clear();
  std::filesystem::path parent = target.parent_path();
  if (parent.empty()) {
    parent = ".";
  }
  const std::filesystem::path temp = parent / temporary_name(target);

  {
    std::ofstream out(temp, std::ios::binary | std::ios::trunc);
    if (!out) {
      ec = std::make_error_code(std::errc::permission_denied);
      return;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    if (!out) {
      ec = std::make_error_code(std::errc::io_error);
      std::error_code ignored;
      std::filesystem::remove(temp, ignored);
      return;
    }
  }

  std::error_code rename_ec;
  std::filesystem::rename(temp, target, rename_ec);
  if (rename_ec) {
    ec = rename_ec;
    std::error_code ignored;
    std::filesystem::remove(temp, ignored);
  }
}

}  // namespace gatekeeper
