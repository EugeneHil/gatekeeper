#include <gtest/gtest.h>

#include <chrono>

#include "panel_session.hpp"

using gatekeeper::LoginThrottle;

namespace {

std::chrono::steady_clock::time_point at(int seconds) {
  return std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(
      std::chrono::duration_cast<std::chrono::steady_clock::duration>(
          std::chrono::duration_cast<std::chrono::seconds>(std::chrono::seconds(seconds)))));
}

}  // namespace

TEST(LoginThrottleTest, RefusalsBelowTheLimitNeverLock) {
  LoginThrottle throttle;
  const auto now = at(0);
  for (int i = 0; i < LoginThrottle::kMaxFailures - 1; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  EXPECT_FALSE(throttle.is_locked("10.0.0.1", now));
}

TEST(LoginThrottleTest, TheFailureThatReachesTheLimitLocksTheSource) {
  LoginThrottle throttle;
  const auto now = at(0);
  for (int i = 0; i < LoginThrottle::kMaxFailures; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  EXPECT_TRUE(throttle.is_locked("10.0.0.1", now));
}

TEST(LoginThrottleTest, TheLockExpiresAndThenRefusalsCountFromScratch) {
  LoginThrottle throttle;
  auto now = at(0);
  for (int i = 0; i < LoginThrottle::kMaxFailures; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  EXPECT_TRUE(
      throttle.is_locked("10.0.0.1", now + LoginThrottle::kLockout - std::chrono::seconds(1)));
  now += LoginThrottle::kLockout;
  EXPECT_FALSE(throttle.is_locked("10.0.0.1", now));
  for (int i = 0; i < LoginThrottle::kMaxFailures; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  EXPECT_TRUE(throttle.is_locked("10.0.0.1", now));
}

TEST(LoginThrottleTest, SourcesAreLockedIndependently) {
  LoginThrottle throttle;
  const auto now = at(0);
  for (int i = 0; i < LoginThrottle::kMaxFailures; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  EXPECT_FALSE(throttle.is_locked("10.0.0.2", now));
  EXPECT_TRUE(throttle.is_locked("10.0.0.1", now));
}

TEST(LoginThrottleTest, ASuccessfulLoginForgetsTheSource) {
  LoginThrottle throttle;
  const auto now = at(0);
  for (int i = 0; i < LoginThrottle::kMaxFailures - 1; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  throttle.reset("10.0.0.1");
  EXPECT_FALSE(throttle.is_locked("10.0.0.1", now));
  for (int i = 0; i < LoginThrottle::kMaxFailures - 1; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  EXPECT_FALSE(throttle.is_locked("10.0.0.1", now));
}

TEST(LoginThrottleTest, SecondsRemainingCountsTheWholeLockout) {
  LoginThrottle throttle;
  const auto now = at(0);
  for (int i = 0; i < LoginThrottle::kMaxFailures; ++i) {
    throttle.register_failure("10.0.0.1", now);
  }
  EXPECT_EQ(throttle.seconds_remaining("10.0.0.1", now), LoginThrottle::kLockout);
  EXPECT_EQ(throttle.seconds_remaining("10.0.0.1", now + std::chrono::seconds(60)),
            LoginThrottle::kLockout - std::chrono::seconds(60));
  EXPECT_EQ(throttle.seconds_remaining("10.0.0.2", now), std::chrono::seconds(0));
}
