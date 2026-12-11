#ifndef GATEKEEPER_FS_UTIL_HPP
#define GATEKEEPER_FS_UTIL_HPP

#include <filesystem>
#include <string_view>
#include <system_error>

namespace gatekeeper {

// Writes |content| to |target| through a sibling temporary file and a rename,
// so readers see either the previous or the new content, never a partial one.
// On failure |ec| is set, the previous target content is untouched and no
// temporary file is left behind.
void write_file_atomic(const std::filesystem::path& target, std::string_view content,
                       std::error_code& ec);

}  // namespace gatekeeper

#endif
