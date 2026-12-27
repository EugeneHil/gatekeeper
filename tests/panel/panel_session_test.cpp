#include "panel_session.hpp"

#include <gtest/gtest.h>

#include <chrono>

using gatekeeper::SessionManager;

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
  std::string session_token;
  std::string csrf_token;
  ASSERT_TRUE(sessions.start(session_token, csrf_token, error)) << error;
  EXPECT_EQ(session_token.size(), 64U);  // 256 bits hex-encoded
  EXPECT_EQ(csrf_token.size(), 64U);
  EXPECT_NE(session_token, csrf_token);
}

TEST(PanelSessionTest, OnlyTheOpenSessionTokenValidates) {
  std::string error;
  SessionManager sessions;
  std::string session_token;
  std::string csrf_token;
  ASSERT_TRUE(sessions.start(session_token, csrf_token, error)) << error;
  EXPECT_TRUE(sessions.session_is_valid(session_token));
  EXPECT_FALSE(sessions.session_is_valid(session_token.substr(0, 32)));
  EXPECT_FALSE(sessions.session_is_valid(""));
}

TEST(PanelSessionTest, ASecondStartReplacesTheSession) {
  std::string error;
  SessionManager sessions;
  std::string first_session;
  std::string first_csrf;
  ASSERT_TRUE(sessions.start(first_session, first_csrf, error)) << error;
  std::string second_session;
  std::string second_csrf;
  ASSERT_TRUE(sessions.start(second_session, second_csrf, error)) << error;
  EXPECT_NE(first_session, second_session);
  EXPECT_TRUE(sessions.session_is_valid(second_session));
  EXPECT_FALSE(sessions.session_is_valid(first_session));
  EXPECT_FALSE(sessions.csrf_is_valid(first_csrf));
  EXPECT_TRUE(sessions.csrf_is_valid(second_csrf));
}

TEST(PanelSessionTest, EndingTheSessionInvalidatesBothTokens) {
  std::string error;
  SessionManager sessions;
  std::string session_token;
  std::string csrf_token;
  ASSERT_TRUE(sessions.start(session_token, csrf_token, error)) << error;
  EXPECT_TRUE(sessions.end());
  EXPECT_FALSE(sessions.session_is_valid(session_token));
  EXPECT_FALSE(sessions.csrf_is_valid(csrf_token));
  EXPECT_EQ(sessions.csrf_token(), "");
  EXPECT_FALSE(sessions.end());
}

TEST(PanelSessionTest, TheSessionExpiresOnTheInjectedClock) {
  FixedClock clock;
  std::string error;
  SessionManager sessions([&clock] { return clock(); });
  std::string session_token;
  std::string csrf_token;
  ASSERT_TRUE(sessions.start(session_token, csrf_token, error)) << error;

  clock.advance(std::chrono::seconds(60));
  EXPECT_TRUE(sessions.session_is_valid(session_token));
  EXPECT_TRUE(sessions.csrf_is_valid(csrf_token));

  clock.advance(std::chrono::seconds(1800));  // past the half-hour lifetime
  EXPECT_FALSE(sessions.session_is_valid(session_token));
  EXPECT_FALSE(sessions.csrf_is_valid(csrf_token));
}

TEST(PanelSessionTest, TheCsrfTokenMatchesOnlyItself) {
  std::string error;
  SessionManager sessions;
  std::string session_token;
  std::string csrf_token;
  ASSERT_TRUE(sessions.start(session_token, csrf_token, error)) << error;
  EXPECT_EQ(sessions.csrf_token(), csrf_token);
  EXPECT_TRUE(sessions.csrf_is_valid(csrf_token));
  EXPECT_FALSE(sessions.csrf_is_valid(csrf_token.substr(0, 32)));
  EXPECT_FALSE(sessions.csrf_is_valid(""));
}
