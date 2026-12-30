#include "stats_sampler.hpp"

#include <cstdlib>
#include <functional>
#include <sstream>
#include <utility>

namespace gatekeeper {
namespace {

// Reads one `key=value` line. Only integer values count.
bool parse_entry(const std::string& line, std::string& key, std::int64_t& value) {
  const std::size_t equals = line.find('=');
  if (equals == std::string::npos || equals == 0 || equals + 1 == line.size()) {
    return false;
  }
  key = line.substr(0, equals);
  const std::string raw = line.substr(equals + 1);
  if (raw.empty() || raw.find_first_not_of("0123456789") != std::string::npos) {
    return false;
  }
  value = std::strtoll(raw.c_str(), nullptr, 10);
  return true;
}

// True when the key counts one denied query: an RPZ action counter for the
// nxdomain or drop action. The names differ between versions: 1.22.0 reports
// num.rpz.action.rpz-nxdomain, other releases num.query.rpz.nxdomain - the
// lab transcripts record what each version calls them.
bool is_deny_key(const std::string& key) {
  if (key.find("rpz") == std::string::npos) {
    return false;
  }
  return key.find("nxdomain") != std::string::npos || key.find(".drop") != std::string::npos;
}

bool is_error_key(const std::string& key) {
  return key.find("num.answer.rcode.SERVFAIL") != std::string::npos ||
         key.find("num.answer.rcode.REFUSED") != std::string::npos;
}

bool is_queries_key(const std::string& key) {
  return key.find("num.queries") == 0 || key.find(".num.queries") != std::string::npos;
}

// Sums every key the matcher accepts. When both per-thread and total keys
// match, only the total keys count. False when nothing matched.
bool sum_matching(const std::map<std::string, std::int64_t>& values,
                  bool (*matches)(const std::string&), std::int64_t& total) {
  total = 0;
  bool totals_seen = false;
  bool any = false;
  for (const auto& entry : values) {
    if (matches(entry.first)) {
      any = true;
      if (entry.first.rfind("total.", 0) == 0) {
        totals_seen = true;
      }
    }
  }
  if (!any) {
    return false;
  }
  for (const auto& entry : values) {
    if (matches(entry.first) && (!totals_seen || entry.first.rfind("total.", 0) == 0)) {
      total += entry.second;
    }
  }
  return true;
}

}  // namespace

std::map<CounterAction, std::int64_t> StatsSampler::absorb(const std::string& stats) {
  std::map<std::string, std::int64_t> current;
  std::istringstream lines(stats);
  std::string line;
  while (std::getline(lines, line)) {
    // unbound-control.exe on Windows writes its report through the console
    // in text mode, so the captured lines end CR LF. The CR belongs to the
    // line break, not the value: without this strip every integer check
    // fails, every delta is zero and the service stores nothing.
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    std::string key;
    std::int64_t value = 0;
    if (parse_entry(line, key, value)) {
      current[std::move(key)] = value;
    }
  }

  std::int64_t deny = 0;
  std::int64_t error = 0;
  std::int64_t queries = 0;
  const bool has_deny = sum_matching(current, is_deny_key, deny);
  const bool has_error = sum_matching(current, is_error_key, error);
  const bool has_queries = sum_matching(current, is_queries_key, queries);

  counts_deny_ = has_deny;
  counts_error_ = has_error;
  counts_allow_ = has_deny && has_queries;

  std::map<CounterAction, std::int64_t> delta;
  delta[CounterAction::kDeny] = 0;
  delta[CounterAction::kError] = 0;
  delta[CounterAction::kAllow] = 0;
  if (have_previous_) {
    std::int64_t previous_deny = 0;
    std::int64_t previous_error = 0;
    std::int64_t previous_queries = 0;
    (void)sum_matching(previous_, is_deny_key, previous_deny);
    (void)sum_matching(previous_, is_error_key, previous_error);
    (void)sum_matching(previous_, is_queries_key, previous_queries);
    if (has_deny) {
      delta[CounterAction::kDeny] = deny > previous_deny ? deny - previous_deny : 0;
    }
    if (has_error) {
      delta[CounterAction::kError] = error > previous_error ? error - previous_error : 0;
    }
    if (has_deny && has_queries) {
      const std::int64_t allowed = queries - deny - error;
      const std::int64_t previous_allowed = previous_queries - previous_deny - previous_error;
      delta[CounterAction::kAllow] = allowed > previous_allowed ? allowed - previous_allowed : 0;
    }
  }
  previous_ = std::move(current);
  have_previous_ = true;
  return delta;
}

}  // namespace gatekeeper
