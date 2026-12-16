#include "resolver_activation.hpp"

#include <gtest/gtest.h>

using gatekeeper::checkconf_accepted;

TEST(CheckconfAcceptedTest, ExitZeroWithoutAnErrorOrAWarningIsAccepted) {
  EXPECT_TRUE(checkconf_accepted(0, "unbound-checkconf: no errors in candidate.conf"));
}

TEST(CheckconfAcceptedTest, AnErrorReportedWithExitZeroIsARejection) {
  // Unbound 1.26.3 on Windows exits 0 and reports the policy file error on stderr.
  EXPECT_FALSE(checkconf_accepted(0,
                                  "unbound-checkconf: no errors in candidate.conf error: "
                                  "parse error policy\\blocks.rpz.tmp 12:10: Syntax error"));
}

TEST(CheckconfAcceptedTest, AWarningReportedWithExitZeroIsARejection) {
  EXPECT_FALSE(checkconf_accepted(0,
                                  "warning: no zonefile policy\\blocks.rpz.missing for "
                                  "blocks.rpz.gatekeeper.test."));
}

TEST(CheckconfAcceptedTest, ANonzeroExitIsARejectionWhateverItSaid) {
  EXPECT_FALSE(checkconf_accepted(1, "unbound-checkconf: no errors"));
  EXPECT_FALSE(checkconf_accepted(2, ""));
}

TEST(CheckconfAcceptedTest, TheWordErrorsWithoutTheColonPrefixIsNotAReport) {
  EXPECT_TRUE(checkconf_accepted(0, "info: processed 3 errors in the zone header"));
}
