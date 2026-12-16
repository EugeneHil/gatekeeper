#ifndef GATEKEEPER_POLICY_STORE_HPP
#define GATEKEEPER_POLICY_STORE_HPP

#include <memory>
#include <string>

#include "policy.hpp"

namespace gatekeeper {

// Owns the active policy. A load either activates a fully validated policy or
// keeps the previous one and records the failure: the last valid policy stays
// in force across bad reloads, matching the GK-3 retention requirement.
class PolicyStore {
 public:
  explicit PolicyStore(std::string source_path);

  // Reads and validates the source file. Returns false and fills |error| when
  // the file cannot be read or the policy is invalid; the active policy is
  // unchanged in that case.
  bool load(std::string& error);

  // Null until the first successful load.
  [[nodiscard]] std::shared_ptr<const Policy> current() const;

  // The error of the most recent failed load; empty after a successful load.
  [[nodiscard]] const std::string& last_error() const;

 private:
  std::string source_path_;
  std::shared_ptr<const Policy> current_;
  std::string last_error_;
};

}  // namespace gatekeeper

#endif
