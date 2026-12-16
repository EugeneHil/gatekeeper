#include "policy.hpp"

#include <gtest/gtest.h>

#include <string>

using gatekeeper::Decision;
using gatekeeper::normalize_domain;
using gatekeeper::Policy;
using gatekeeper::RuleAction;

TEST(NormalizeDomain, LowercasesAndStripsOneTrailingDot) {
  EXPECT_EQ(normalize_domain("EXAMPLE.Test."), "example.test");
  EXPECT_EQ(normalize_domain("EXAMPLE.Test"), "example.test");
  EXPECT_EQ(normalize_domain("example.test"), "example.test");
}

TEST(NormalizeDomain, RejectsInvalidNames) {
  EXPECT_FALSE(normalize_domain("").has_value());
  EXPECT_FALSE(normalize_domain(".").has_value());
  EXPECT_FALSE(normalize_domain("..").has_value());
  EXPECT_FALSE(normalize_domain("a..b").has_value());
  EXPECT_FALSE(normalize_domain(".a.b").has_value());
  // 64-character label.
  EXPECT_FALSE(normalize_domain(std::string(64, 'a') + ".test").has_value());
  EXPECT_TRUE(normalize_domain(std::string(63, 'a') + ".test").has_value());
  // 254-character name.
  std::string too_long(255, 'a');
  too_long.replace(too_long.size() - 5, 5, ".test");
  EXPECT_FALSE(normalize_domain(too_long).has_value());
  EXPECT_FALSE(normalize_domain("-a.test").has_value());
  EXPECT_FALSE(normalize_domain("a-.test").has_value());
  EXPECT_FALSE(normalize_domain("a b.test").has_value());
  EXPECT_FALSE(normalize_domain("a_b.test").has_value());
  EXPECT_FALSE(normalize_domain("*.test").has_value());
  EXPECT_FALSE(normalize_domain("exämple.test").has_value());
  // Control characters are rejected, never folded into a digit or a hyphen.
  EXPECT_FALSE(normalize_domain(std::string("exa\020mple.test")).has_value());
  EXPECT_FALSE(normalize_domain(std::string("exa\rmple.test")).has_value());
  EXPECT_FALSE(normalize_domain(std::string("a\021") + "b.test").has_value());
  EXPECT_TRUE(normalize_domain("1a.test").has_value());
  EXPECT_TRUE(normalize_domain("a-b.test").has_value());
}

std::shared_ptr<const Policy> make_policy(const std::string& json) {
  std::string error;
  auto policy = Policy::from_json(json, error);
  if (!policy) {
    ADD_FAILURE() << "policy unexpectedly rejected: " << error;
    return nullptr;
  }
  return policy;
}

TEST(PolicyEngine, BlocksNameAndItsChildrenOnly) {
  auto policy =
      make_policy(R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})");
  EXPECT_EQ(policy->decide("example.test"), Decision::kBlock);
  EXPECT_EQ(policy->decide("child.example.test"), Decision::kBlock);
  EXPECT_EQ(policy->decide("deep.child.example.test"), Decision::kBlock);
  // Label boundaries: these names only contain the blocked name as a substring.
  EXPECT_EQ(policy->decide("otherexample.test"), Decision::kUnmatched);
  EXPECT_EQ(policy->decide("example.testing"), Decision::kUnmatched);
  EXPECT_EQ(policy->decide("example.testz"), Decision::kUnmatched);
  EXPECT_EQ(policy->decide("unrelated.test"), Decision::kUnmatched);
}

TEST(PolicyEngine, MoreSpecificRuleWinsOverItsParent) {
  auto policy = make_policy(R"({"version":1,"rules":[)"
                            R"({"domain":"example.test","action":"block"},)"
                            R"({"domain":"safe.example.test","action":"allow"}]})");
  EXPECT_EQ(policy->decide("example.test"), Decision::kBlock);
  EXPECT_EQ(policy->decide("safe.example.test"), Decision::kAllow);
  EXPECT_EQ(policy->decide("page.safe.example.test"), Decision::kAllow);
  EXPECT_EQ(policy->decide("other.example.test"), Decision::kBlock);
}

TEST(PolicyEngine, DecidesOnNormalizedQueries) {
  auto policy =
      make_policy(R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})");
  EXPECT_EQ(policy->decide("EXAMPLE.TEST."), Decision::kBlock);
  EXPECT_EQ(policy->decide("Child.Example.Test"), Decision::kBlock);
}

TEST(PolicyEngine, UnmatchedNamesAreAllowed) {
  auto policy = make_policy(R"({"version":1,"rules":[]})");
  EXPECT_EQ(policy->decide("anything.test"), Decision::kUnmatched);
}

TEST(PolicyEngine, RejectsDuplicateAndConflictingRules) {
  std::string error;
  EXPECT_FALSE(Policy::from_json(R"({"version":1,"rules":[)"
                                 R"({"domain":"example.test","action":"block"},)"
                                 R"({"domain":"example.test","action":"block"}]})",
                                 error));
  EXPECT_FALSE(Policy::from_json(R"({"version":1,"rules":[)"
                                 R"({"domain":"example.test","action":"block"},)"
                                 R"({"domain":"example.test","action":"allow"}]})",
                                 error));
  // Duplicates after normalization count as duplicates too.
  EXPECT_FALSE(Policy::from_json(R"({"version":1,"rules":[)"
                                 R"({"domain":"example.test","action":"block"},)"
                                 R"({"domain":"EXAMPLE.TEST.","action":"block"}]})",
                                 error));
}

TEST(PolicyEngine, RejectsInvalidDocuments) {
  std::string error;
  EXPECT_FALSE(Policy::from_json("not json", error));
  EXPECT_FALSE(Policy::from_json(R"({"rules":[]})", error));
  EXPECT_FALSE(Policy::from_json(R"({"version":2,"rules":[]})", error));
  EXPECT_FALSE(Policy::from_json(R"({"version":1})", error));
  EXPECT_FALSE(Policy::from_json(R"({"version":1,"rules":{}})", error));
  EXPECT_FALSE(Policy::from_json(
      R"({"version":1,"rules":[{"domain":"example.test","action":"drop"}]})", error));
  EXPECT_FALSE(
      Policy::from_json(R"({"version":1,"rules":[{"domain":"","action":"block"}]})", error));
  EXPECT_FALSE(
      Policy::from_json(R"({"version":1,"rules":[{"domain":"*.test","action":"block"}]})", error));
  EXPECT_FALSE(Policy::from_json(R"({"version":1,"rules":[{"action":"block"}]})", error));
}

TEST(PolicyEngine, RejectsAnExceptionThatCoversABlockedName) {
  std::string error;
  // The resolver reads exceptions before blocks and the first match decides, so
  // this exception would switch the block off without any error at run time.
  EXPECT_FALSE(Policy::from_json(R"({"version":1,"rules":[)"
                                 R"({"domain":"example.test","action":"allow"},)"
                                 R"({"domain":"bad.example.test","action":"block"}]})",
                                 error));
  EXPECT_NE(error.find("covers"), std::string::npos) << error;
  EXPECT_FALSE(Policy::from_json(R"({"version":1,"rules":[)"
                                 R"({"domain":"example.test","action":"allow"},)"
                                 R"({"domain":"bad.example.test","action":"block"},)"
                                 R"({"domain":"other.test","action":"block"}]})",
                                 error));
  // An exception inside a blocked name is the intended shape.
  EXPECT_TRUE(Policy::from_json(R"({"version":1,"rules":[)"
                                R"({"domain":"example.test","action":"block"},)"
                                R"({"domain":"safe.example.test","action":"allow"}]})",
                                error))
      << error;
  // Names that do not overlap do not interact.
  EXPECT_TRUE(Policy::from_json(R"({"version":1,"rules":[)"
                                R"({"domain":"example.test","action":"allow"},)"
                                R"({"domain":"other.test","action":"block"}]})",
                                error))
      << error;
}

TEST(PolicyEngine, RulesKeepNormalizedOrderForRenderers) {
  auto policy = make_policy(R"({"version":1,"rules":[)"
                            R"({"domain":"z.example.test","action":"block"},)"
                            R"({"domain":"example.test","action":"block"},)"
                            R"({"domain":"safe.example.test","action":"allow"}]})");
  ASSERT_EQ(policy->rules().size(), 3u);
  EXPECT_EQ(policy->rules()[0].domain, "example.test");
  EXPECT_EQ(policy->rules()[0].action, RuleAction::kBlock);
  EXPECT_EQ(policy->rules()[1].domain, "safe.example.test");
  EXPECT_EQ(policy->rules()[1].action, RuleAction::kAllow);
  EXPECT_EQ(policy->rules()[2].domain, "z.example.test");
}
