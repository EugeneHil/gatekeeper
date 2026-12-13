#include "conf_template.hpp"

#include <gtest/gtest.h>

#include <map>
#include <string>

using gatekeeper::render_template;

namespace {

std::map<std::string, std::string> values(
    std::initializer_list<std::pair<const std::string, std::string>> pairs) {
  return std::map<std::string, std::string>(pairs);
}

}  // namespace

TEST(ConfTemplateTest, FillsOnePlaceholder) {
  std::string out;
  std::string error;
  ASSERT_TRUE(
      render_template("listen: {{listen}}\n", values({{"listen", "127.0.0.1"}}), out, error));
  EXPECT_EQ(out, "listen: 127.0.0.1\n");
  EXPECT_TRUE(error.empty());
}

TEST(ConfTemplateTest, FillsRepeatedPlaceholdersAndKeepsUnknownText) {
  std::string out;
  std::string error;
  ASSERT_TRUE(render_template("{{a}} {{b}} {{a}}", values({{"a", "x"}, {"b", "y"}}), out, error));
  EXPECT_EQ(out, "x y x");
}

TEST(ConfTemplateTest, TextWithoutPlaceholdersPassesThrough) {
  std::string out;
  std::string error;
  ASSERT_TRUE(render_template("nothing to fill", values({}), out, error));
  EXPECT_EQ(out, "nothing to fill");
}

TEST(ConfTemplateTest, UnknownNameIsAnError) {
  std::string out;
  std::string error;
  EXPECT_FALSE(render_template("{{listen}}", values({{"port", "5302"}}), out, error));
  EXPECT_NE(error.find("listen"), std::string::npos) << error;
}

TEST(ConfTemplateTest, PlaceholderLeftBehindIsAnError) {
  std::string out;
  std::string error;
  EXPECT_FALSE(render_template("a {{first}} b", values({{"second", "x"}}), out, error));
  EXPECT_NE(error.find("{{first}}"), std::string::npos) << error;
}

TEST(ConfTemplateTest, AValueWithControlCharactersIsRejected) {
  // The values land verbatim in the resolver config, so a newline would let a
  // value inject its own config lines. Paths never contain control bytes.
  std::string out;
  std::string error;
  EXPECT_FALSE(render_template("interface: {{listen}}\n",
                               values({{"listen", "1.2.3.4\nforward-addr: evil@53"}}), out, error));
  EXPECT_NE(error.find("listen"), std::string::npos) << error;
  EXPECT_TRUE(out.empty());
}

TEST(ConfTemplateTest, ValueHoldingAPlaceholderIsRejectedLikeTheLabDoes) {
  // run.py render() searches the whole output for placeholders left behind, so a
  // value that looks like one is an error too: paths never contain {{.
  std::string out;
  std::string error;
  EXPECT_FALSE(render_template("{{a}}", values({{"a", "{{b}}"}, {"b", "x"}}), out, error));
  EXPECT_NE(error.find("{{b}}"), std::string::npos) << error;
}
