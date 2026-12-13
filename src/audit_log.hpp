#ifndef GATEKEEPER_AUDIT_LOG_HPP
#define GATEKEEPER_AUDIT_LOG_HPP

#include <cstdint>
#include <initializer_list>
#include <string>
#include <system_error>
#include <utility>

namespace gatekeeper {

// The audit trail of the service: one JSON object per line, append-only, with
// a UTC timestamp per event. Privacy by construction (plan GK-4, R5 of ADR
// 0002): the record takes named fields only, and there is no free-form
// message field, so a query name or a client address has no place to sneak
// in. What goes in stays the caller's decision - policy domains are
// configuration and belong in a policy event; queries never do.
class AuditLog {
 public:
  explicit AuditLog(std::string path);

  // Appends one event. |fields| are name/value string pairs; values are
  // JSON-escaped. False and |ec| set when the file cannot be written.
  bool record(const std::string& event,
              std::initializer_list<std::pair<const char*, const char*>> fields,
              std::error_code& ec);

 private:
  std::string path_;
};

}  // namespace gatekeeper

#endif
