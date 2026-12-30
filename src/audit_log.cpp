// Temporary CI verification.
#include "audit_log.hpp"

#include <array>
#include <cstdio>
#include <ctime>
#include <fstream>

namespace gatekeeper {
namespace {

// UTC timestamp of now, e.g. 2026-12-12T18:04:00Z.
std::string utc_now() {
  std::time_t now = std::time(nullptr);
  std::tm utc{};
#ifdef _WIN32
  gmtime_s(&utc, &now);
#else
  gmtime_r(&now, &utc);
#endif
  std::array<char, 32> buffer{};
  std::strftime(buffer.data(), buffer.size(), "%Y-%m-%dT%H:%M:%SZ", &utc);
  return {buffer.data()};
}

// JSON string escaping: quotes, backslashes and the control characters that
// would break the one-object-per-line format.
std::string escape(const char* value) {
  std::string out;
  for (const char* p = value; *p != '\0'; ++p) {
    const auto c = static_cast<unsigned char>(*p);
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20U) {
          std::array<char, 7> escape_buffer{};
          std::snprintf(escape_buffer.data(), escape_buffer.size(), "\\u%04x", c);
          out += escape_buffer.data();
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  return out;
}

}  // namespace

AuditLog::AuditLog(std::string path) : path_(std::move(path)) {}

bool AuditLog::record(const std::string& event,
                      std::initializer_list<std::pair<const char*, const char*>> fields,
                      std::error_code& ec) {
  ec.clear();
  std::string line = R"({"event":")" + escape(event.c_str()) + R"(","at":")" + utc_now() + R"(")";
  for (const auto& [name, value] : fields) {
    line += R"(,")";
    line += escape(name);
    line += R"(":")";
    line += escape(value);
    line += '"';
  }
  line += "}\n";

  std::ofstream out(path_, std::ios::binary | std::ios::app);
  if (!out) {
    ec = std::make_error_code(std::errc::permission_denied);
    return false;
  }
  out.write(line.data(), static_cast<std::streamsize>(line.size()));
  out.close();
  if (!out) {
    ec = std::make_error_code(std::errc::io_error);
    return false;
  }
  return true;
}

}  // namespace gatekeeper
