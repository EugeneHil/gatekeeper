#include "stats_sampler.hpp"

#include <gtest/gtest.h>

#include <map>
#include <string>

using gatekeeper::CounterAction;
using gatekeeper::StatsSampler;

namespace {

// The naming 1.22.0 on macOS reported (ADR 0006), with the total prefix.
const char* kModernStats =
    "thread0.num.queries=10\n"
    "total.num.queries=10\n"
    "total.num.cachehits=3\n"
    "total.num.cachemiss=7\n"
    "total.num.answer.rcode.NOERROR=6\n"
    "total.num.answer.rcode.SERVFAIL=1\n"
    "total.num.answer.rcode.NXDOMAIN=3\n"
    "total.num.rpz.action.rpz-nxdomain=3\n"
    "total.num.rpz.action.rpz-passthru=6\n";

const char* kLegacyStats =
    "thread0.num.queries=4\n"
    "total.num.queries=4\n"
    "total.num.cachehits=1\n"
    "total.num.cachemiss=3\n"
    "total.num.answer.rcode.NOERROR=2\n"
    "total.num.answer.rcode.SERVFAIL=0\n"
    "total.num.answer.rcode.NXDOMAIN=1\n";

}  // namespace

TEST(StatsSamplerTest, ReadsDenyFromTheRpzActionCountersOfAModernResolver) {
  StatsSampler sampler;
  (void)sampler.absorb(kModernStats);  // baseline only
  EXPECT_TRUE(sampler.counts_deny());
  const std::map<CounterAction, std::int64_t> delta = sampler.absorb(
      "total.num.queries=18\ntotal.num.query.rpz.nxdomain=5\n"
      "total.num.answer.rcode.SERVFAIL=2\n");
  EXPECT_EQ(delta.at(CounterAction::kDeny), 2);   // 5 - 3
  EXPECT_EQ(delta.at(CounterAction::kError), 1);  // 2 - 1
  EXPECT_EQ(delta.at(CounterAction::kAllow), 5);  // 8 new queries, 2 denied, 1 errored
  EXPECT_TRUE(sampler.counts_allow());
}

TEST(StatsSamplerTest, CountersAreCumulativeDeltasBetweenAbsorbs) {
  StatsSampler sampler;
  (void)sampler.absorb(kModernStats);
  const std::map<CounterAction, std::int64_t> delta = sampler.absorb(
      "total.num.queries=12\ntotal.num.query.rpz.nxdomain=5\n"
      "total.num.answer.rcode.SERVFAIL=1\n");
  EXPECT_EQ(delta.at(CounterAction::kDeny), 2);   // 5 - 3
  EXPECT_EQ(delta.at(CounterAction::kError), 0);  // 1 - 1
  EXPECT_EQ(delta.at(CounterAction::kAllow), 0);  // 12 - 10 - 2 - 0
}

TEST(StatsSamplerTest, AResolverWithoutRpzCountersReportsDenyUnavailable) {
  StatsSampler sampler;
  const std::map<CounterAction, std::int64_t> delta = sampler.absorb(kLegacyStats);
  EXPECT_FALSE(sampler.counts_deny());
  EXPECT_EQ(delta.at(CounterAction::kDeny), 0);
  // Without the RPZ counters the allow figure would be a guess, so it is not
  // reported as exact either: NXDOMAIN answers may be policy or upstream.
  EXPECT_FALSE(sampler.counts_allow());
  EXPECT_EQ(delta.at(CounterAction::kError), 0);  // SERVFAIL exists, so errors are exact
  EXPECT_TRUE(sampler.counts_error());
}

TEST(StatsSamplerTest, TheFirstAbsorbProducesNoDelta) {
  StatsSampler sampler;
  const std::map<CounterAction, std::int64_t> first = sampler.absorb(kModernStats);
  EXPECT_EQ(first.at(CounterAction::kDeny), 0);
  EXPECT_EQ(first.at(CounterAction::kAllow), 0);
  EXPECT_TRUE(sampler.counts_deny());
}

TEST(StatsSamplerTest, CountsTheSameWhenAWindowsConsoleWritesCRLFLineEndings) {
  // unbound-control.exe on Windows writes its report through the console in
  // text mode, so every line ends CR LF. The captured report must count
  // exactly as its LF twin does; a rejected CR ending silently turns every
  // delta into zero and the service stores nothing.
  StatsSampler sampler;
  (void)sampler.absorb(kModernStats);  // baseline only
  const std::map<CounterAction, std::int64_t> delta = sampler.absorb(
      "total.num.queries=18\r\ntotal.num.query.rpz.nxdomain=5\r\n"
      "total.num.answer.rcode.SERVFAIL=2\r\n");
  EXPECT_EQ(delta.at(CounterAction::kDeny), 2);   // 5 - 3
  EXPECT_EQ(delta.at(CounterAction::kError), 1);  // 2 - 1
  EXPECT_EQ(delta.at(CounterAction::kAllow), 5);  // 8 new queries, 2 denied, 1 errored
  EXPECT_TRUE(sampler.counts_deny());
  EXPECT_TRUE(sampler.counts_error());
  EXPECT_TRUE(sampler.counts_allow());
}

TEST(StatsSamplerTest, MalformedLinesAreSkippedWithoutAnError) {
  StatsSampler sampler;
  const std::map<CounterAction, std::int64_t> delta = sampler.absorb(
      "not a stats line\ntotal.num.queries=abc\n\ntotal.num.query.rpz.nxdomain=2\n"
      "total.num.queries=5\n");
  EXPECT_EQ(delta.at(CounterAction::kDeny), 0);  // first absorb: baseline only
  EXPECT_TRUE(sampler.counts_deny());
  EXPECT_EQ(delta.at(CounterAction::kAllow), 0);
}

TEST(StatsSamplerTest, ACounterThatDisappearsBetweenAbsorbsStopsBeingCounted) {
  StatsSampler sampler;
  (void)sampler.absorb(kModernStats);
  const std::map<CounterAction, std::int64_t> delta = sampler.absorb(kLegacyStats);
  EXPECT_FALSE(sampler.counts_deny());
  EXPECT_EQ(delta.at(CounterAction::kDeny), 0);
}
