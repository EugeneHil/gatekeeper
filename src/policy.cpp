#include "policy.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>
#include <set>
#include <utility>

namespace gatekeeper {
namespace {

constexpr int kSupportedVersion = 1;

std::string rule_error(const std::string& domain, const std::string& reason) {
  return "invalid rule for '" + domain + "': " + reason;
}

}  // namespace

std::optional<std::string> normalize_domain(std::string_view name) {
  if (!name.empty() && name.back() == '.') {
    name.remove_suffix(1);
  }
  if (name.empty() || name.size() > 253) {
    return std::nullopt;
  }
  std::string result;
  result.reserve(name.size());
  std::size_t label_length = 0;
  for (const char c : name) {
    if (c == '.') {
      if (label_length == 0 || label_length > 63) {
        return std::nullopt;
      }
      label_length = 0;
      result.push_back('.');
      continue;
    }
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc >= 0x80) {
      return std::nullopt;  // Only ASCII host names; no IDN handling here.
    }
    const char lower = static_cast<char>(uc | 0x20);
    const bool letter = lower >= 'a' && lower <= 'z';
    const bool digit = uc >= '0' && uc <= '9';
    if (!letter && !digit && c != '-') {
      return std::nullopt;
    }
    ++label_length;
    result.push_back(letter ? lower : c);
  }
  if (label_length == 0 || label_length > 63) {
    return std::nullopt;
  }
  // Leading or trailing hyphen in a label.
  for (std::size_t pos = 0; pos < result.size();) {
    const std::size_t next = result.find('.', pos);
    const std::size_t end = next == std::string::npos ? result.size() : next;
    if (result[pos] == '-' || result[end - 1] == '-') {
      return std::nullopt;
    }
    pos = end + 1;
  }
  return result;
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
    error = "unsupported or missing \"version\"; expected " + std::to_string(kSupportedVersion);
    return nullptr;
  }
  const auto rules = document.find("rules");
  if (rules == document.end() || !rules->is_array()) {
    error = "\"rules\" must be an array";
    return nullptr;
  }
  auto policy = std::shared_ptr<Policy>(new Policy());
  std::set<std::string> seen;
  for (const auto& entry : *rules) {
    if (!entry.is_object() || !entry.contains("domain") || !entry.contains("action") ||
        !entry["domain"].is_string() || !entry["action"].is_string()) {
      error = "every rule needs a string \"domain\" and a string \"action\"";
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
    if (exact || child) {
      if (best == nullptr || best->domain.size() < rule.domain.size()) {
        best = &rule;
      }
    }
  }
  if (best == nullptr) {
    return Decision::kUnmatched;
  }
  return best->action == RuleAction::kAllow ? Decision::kAllow : Decision::kBlock;
}

const std::vector<Rule>& Policy::rules() const { return rules_; }

}  // namespace gatekeeper
