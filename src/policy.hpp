#ifndef GATEKEEPER_POLICY_HPP
#define GATEKEEPER_POLICY_HPP

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace gatekeeper {

// Normalizes a domain name for policy matching: lowercases it and strips one
// trailing dot. Returns std::nullopt when the name is not a valid DNS host
// name: empty, empty or over-long labels, characters outside letters, digits
// and hyphens, a leading or trailing hyphen in a label, or non-ASCII bytes.
std::optional<std::string> normalize_domain(std::string_view name);

enum class RuleAction : std::uint8_t { kAllow, kBlock };
enum class Decision : std::uint8_t { kAllow, kBlock, kUnmatched };

struct Rule {
  std::string domain;  // normalized
  RuleAction action;
};

// Immutable, validated policy. Names no rule matches are allowed (forwarded).
class Policy {
 public:
  // Parses {"version":1,"rules":[{"domain":"...","action":"allow|block"}, ...]}.
  // Syntax errors, invalid rules and duplicate or conflicting rules set |error|
  // and return null.
  static std::shared_ptr<const Policy> from_json(const std::string& json, std::string& error);

  // The most specific (longest) matching rule wins. A rule matches its own
  // name and every name at or below it, on whole labels only. Queries are
  // normalized first; a query that is not a valid host name is unmatched.
  [[nodiscard]] Decision decide(std::string_view query_name) const;

  // Normalized rules sorted by domain, for deterministic rendering.
  [[nodiscard]] const std::vector<Rule>& rules() const;

 private:
  Policy() = default;
  std::vector<Rule> rules_;
};

}  // namespace gatekeeper

#endif
