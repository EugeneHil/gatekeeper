#include "policy.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <nlohmann/json.hpp>
#include <set>
#include <utility>

namespace gatekeeper {
namespace {

constexpr int kSupportedVersion = 1;
constexpr std::size_t kMaxNameLength = 253;
constexpr std::size_t kMaxLabelLength = 63;

std::string rule_error(const std::string& domain, const std::string& reason) {
  return "invalid rule for '" + domain + "': " + reason;
}

// A label is 1 to 63 characters of letters, digits and hyphens, and neither
// starts nor ends with a hyphen. Non-ASCII bytes are rejected.
bool valid_label(std::string_view label) {
  if (label.empty() || label.size() > kMaxLabelLength) {
    return false;
  }
  if (label.front() == '-' || label.back() == '-') {
    return false;
  }
  return std::all_of(label.begin(), label.end(), [](char c) {
    const bool letter = c >= 'a' && c <= 'z';
    const bool digit = c >= '0' && c <= '9';
    return letter || digit || c == '-';
  });
}

}  // namespace

std::optional<std::string> normalize_domain(std::string_view name) {
  if (!name.empty() && name.back() == '.') {
    name.remove_suffix(1);
  }
  if (name.empty() || name.size() > kMaxNameLength) {
    return std::nullopt;
  }
  const bool all_ascii = std::all_of(name.begin(), name.end(),
                                     [](char c) { return static_cast<unsigned char>(c) < 0x80; });
  if (!all_ascii) {
    return std::nullopt;  // Only ASCII host names; no IDN handling here.
  }
  std::string lowered;
  lowered.reserve(name.size());
  std::transform(name.begin(), name.end(), std::back_inserter(lowered), [](char c) {
    return static_cast<char>(static_cast<unsigned char>(c) | static_cast<unsigned char>(0x20));
  });
  std::size_t start = 0;
  while (true) {
    const std::size_t dot = lowered.find('.', start);
    const std::size_t end = dot == std::string::npos ? lowered.size() : dot;
    if (!valid_label(lowered.substr(start, end - start))) {
      return std::nullopt;
    }
    if (end == lowered.size()) {
      break;
    }
    start = end + 1;
  }
  return lowered;
}

std::shared_ptr<const Policy> Policy::from_json(const std::string& json, std::string& error) {
  nlohmann::json document;
  try {
    document = nlohmann::json::parse(json);
  } catch (const nlohmann::json::exception& exc) {
    error = std::string("malformed JSON: ") + exc.what();
    return nullptr;
  }
  if (!document.is_object()) {
    error = "top-level document must be an object";
    return nullptr;
  }
  const auto version = document.find("version");
  if (version == document.end() || !version->is_number_integer() ||
      version->get<int>() != kSupportedVersion) {
    error = R"(unsupported or missing "version"; expected )" + std::to_string(kSupportedVersion);
    return nullptr;
  }
  const auto rules = document.find("rules");
  if (rules == document.end() || !rules->is_array()) {
    error = R"("rules" must be an array)";
    return nullptr;
  }
  auto policy = std::shared_ptr<Policy>(new Policy());
  std::set<std::string> seen;
  for (const auto& entry : *rules) {
    if (!entry.is_object() || !entry.contains("domain") || !entry.contains("action") ||
        !entry["domain"].is_string() || !entry["action"].is_string()) {
      error = R"(every rule needs a string "domain" and a string "action")";
      return nullptr;
    }
    const auto domain = normalize_domain(entry["domain"].get<std::string>());
    if (!domain) {
      error = rule_error(entry["domain"].get<std::string>(), "not a valid host name");
      return nullptr;
    }
    const std::string action = entry["action"].get<std::string>();
    RuleAction parsed = RuleAction::kBlock;
    if (action == "allow") {
      parsed = RuleAction::kAllow;
    } else if (action != "block") {
      error = rule_error(*domain, "unknown action '" + action + "'");
      return nullptr;
    }
    const auto inserted = seen.insert(*domain).second;
    if (!inserted) {
      error = rule_error(*domain, "duplicate rule");
      return nullptr;
    }
    policy->rules_.push_back(Rule{*domain, parsed});
  }
  std::sort(policy->rules_.begin(), policy->rules_.end(),
            [](const Rule& a, const Rule& b) { return a.domain < b.domain; });
  error.clear();
  return policy;
}

Decision Policy::decide(std::string_view query_name) const {
  const auto query = normalize_domain(query_name);
  if (!query) {
    return Decision::kUnmatched;
  }
  const Rule* best = nullptr;
  for (const Rule& rule : rules_) {
    const bool exact = *query == rule.domain;
    const bool child = query->size() > rule.domain.size() &&
                       query->compare(query->size() - rule.domain.size() - 1,
                                      rule.domain.size() + 1, "." + rule.domain) == 0;
    if ((exact || child) && (best == nullptr || best->domain.size() < rule.domain.size())) {
      best = &rule;
    }
  }
  if (best == nullptr) {
    return Decision::kUnmatched;
  }
  return best->action == RuleAction::kAllow ? Decision::kAllow : Decision::kBlock;
}

const std::vector<Rule>& Policy::rules() const { return rules_; }

}  // namespace gatekeeper
