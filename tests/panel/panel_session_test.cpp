#include "panel_session.hpp"

#include <gtest/gtest.h>

#include <chrono>

using gatekeeper::SessionManager;
using gatekeeper::SessionTokens;

namespace {

// A clock the tests move by hand.
class FixedClock {
 public:
  std::chrono::steady_clock::time_point operator()() const { return time_; }
  void advance(std::chrono::seconds seconds) { time_ += seconds; }

 private:
  std::chrono::steady_clock::time_point time_ = std::chrono::steady_clock::now();
};

}  // namespace

TEST(PanelSessionTest, StartingCreatesTwoDistinctHexTokens) {
  std::string error;
  SessionManager sessions;
  SessionTokens tokens;
  ASSERT_TRUE(sessions.start(tokens, error)) << error;
  EXPECT_EQ(tokens.session.size(), 64U);  // 256 bits hex-encoded
  EXPECT_EQ(tokens.csrf.size(), 64U);
  EXPECT_NE(tokens.session, tokens.csrf);
}

TEST(PanelSessionTest, OnlyTheOpenSessionTokenValidates) {
  std::string error;
  SessionManager sessions;
  SessionTokens tokens;
  ASSERT_TRUE(sessions.start(tokens, error)) << error;
  EXPECT_TRUE(sessions.session_is_valid(tokens.session));
  EXPECT_FALSE(sessions.session_is_valid(tokens.session.substr(0, 32)));
  EXPECT_FALSE(sessions.session_is_valid(""));
}

TEST(PanelSessionTest, ASecondStartReplacesTheSession) {
  std::string error;
  SessionManager sessions;
  SessionTokens first;
  ASSERT_TRUE(sessions.start(first, error)) << error;
  SessionTokens second;
  ASSERT_TRUE(sessions.start(second, error)) << error;
  EXPECT_NE(first.session, second.session);
  EXPECT_TRUE(sessions.session_is_valid(second.session));
  EXPECT_FALSE(sessions.session_is_valid(first.session));
  EXPECT_FALSE(sessions.csrf_is_valid(first.csrf));
  EXPECT_TRUE(sessions.csrf_is_valid(second.csrf));
}

TEST(PanelSessionTest, EndingTheSessionInvalidatesBothTokens) {
  std::string error;
  SessionManager sessions;
  SessionTokens tokens;
  ASSERT_TRUE(sessions.start(tokens, error)) << error;
  EXPECT_TRUE(sessions.end());
  EXPECT_FALSE(sessions.session_is_valid(tokens.session));
  EXPECT_FALSE(sessions.csrf_is_valid(tokens.csrf));
  EXPECT_EQ(sessions.csrf_token(), "");
  EXPECT_FALSE(sessions.end());
}

TEST(PanelSessionTest, TheSessionExpiresOnTheInjectedClock) {
  FixedClock clock;
  std::string error;
  SessionManager sessions([&clock] { return clock(); });
  SessionTokens tokens;
  ASSERT_TRUE(sessions.start(tokens, error)) << error;

  clock.advance(std::chrono::seconds(60));
  EXPECT_TRUE(sessions.session_is_valid(tokens.session));
  EXPECT_TRUE(sessions.csrf_is_valid(tokens.csrf));

  clock.advance(std::chrono::seconds(1800));  // past the half-hour lifetime
  EXPECT_FALSE(sessions.session_is_valid(tokens.session));
  EXPECT_FALSE(sessions.csrf_is_valid(tokens.csrf));
}

TEST(PanelSessionTest, TheCsrfTokenMatchesOnlyItself) {
  std::string error;
  SessionManager sessions;
  SessionTokens tokens;
  ASSERT_TRUE(sessions.start(tokens, error)) << error;
  EXPECT_EQ(sessions.csrf_token(), tokens.csrf);
  EXPECT_TRUE(sessions.csrf_is_valid(tokens.csrf));
  EXPECT_FALSE(sessions.csrf_is_valid(tokens.csrf.substr(0, 32)));
  EXPECT_FALSE(sessions.csrf_is_valid(""));
}
