#ifndef GATEKEEPER_STATS_SAMPLER_HPP
#define GATEKEEPER_STATS_SAMPLER_HPP

#include <cstdint>
#include <map>
#include <string>

#include "store.hpp"

namespace gatekeeper {

// Turns `unbound-control stats_noreset` output into the aggregate counters the
// store keeps, as deltas between two polls. No query names and no client
// addresses are read: the stats are aggregates.
//
// Which counters a resolver reports depends on its version. The RPZ action
// counters (1.26 and newer) make deny and allow exact; on a resolver without
// them (observed on 1.22.0) deny stays unavailable and allow would be a guess
// - counts_allow() says so, and the caller must not present the numbers as
// exact. SERVFAIL answers are counted exactly wherever they exist.
class StatsSampler {
 public:
  // Parses one stats output, keeps the counters as the new baseline and
  // returns the delta since the previous call. The first call only sets the
  // baseline and returns zeros.
  std::map<CounterAction, std::int64_t> absorb(const std::string& stats);

  [[nodiscard]] bool counts_allow() const { return counts_allow_; }
  [[nodiscard]] bool counts_deny() const { return counts_deny_; }
  [[nodiscard]] bool counts_error() const { return counts_error_; }

 private:
  std::map<std::string, std::int64_t> previous_;
  bool have_previous_ = false;
  bool counts_allow_ = false;
  bool counts_deny_ = false;
  bool counts_error_ = false;
};

}  // namespace gatekeeper

#endif
