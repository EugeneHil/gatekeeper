#include "stats_sampler.hpp"

#include <cstdlib>
#include <vector>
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

// Sums the named counters, or returns false when none of them is present.
bool sum_of(const std::map<std::string, std::int64_t>& values,
            const std::vector<std::string>& keys, std::int64_t& total) {
  total = 0;
  bool found = false;
  for (const std::string& key : keys) {
    const auto found_key = values.find(key);
    if (found_key != values.end()) {
      total += found_key->second;
      found = true;
    }
  }
  return found;
}

}  // namespace

std::map<CounterAction, std::int64_t> StatsSampler::absorb(const std::string& stats) {
  std::map<std::string, std::int64_t> current;
  std::istringstream lines(stats);
  std::string line;
  while (std::getline(lines, line)) {
    std::string key;
    std::int64_t value = 0;
    if (parse_entry(line, key, value)) {
      current[std::move(key)] = value;
    }
  }

  std::int64_t deny = 0;
  std::int64_t error = 0;
  std::int64_t queries = 0;
  const bool has_deny =
      sum_of(current, {"total.num.query.rpz.nxdomain", "total.num.query.rpz.drop"}, deny);
  const bool has_error =
      sum_of(current, {"total.num.answer.rcode.SERVFAIL", "total.num.answer.rcode.REFUSED"}, error);
  const bool has_queries = sum_of(current, {"total.num.queries"}, queries);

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
    (void)sum_of(previous_, {"total.num.query.rpz.nxdomain", "total.num.query.rpz.drop"},
                 previous_deny);
    (void)sum_of(previous_,
                 {"total.num.answer.rcode.SERVFAIL", "total.num.answer.rcode.REFUSED"},
                 previous_error);
    (void)sum_of(previous_, {"total.num.queries"}, previous_queries);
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
