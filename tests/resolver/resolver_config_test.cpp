#include "resolver_config.hpp"

#include <gtest/gtest.h>

using gatekeeper::ResolverConfig;

namespace {

const char* kFull = R"({
  "unbound": "C:\\Program Files\\Unbound\\unbound.exe",
  "unboundCheckconf": "C:\\Program Files\\Unbound\\unbound-checkconf.exe",
  "unboundControl": "C:\\Program Files\\Unbound\\unbound-control.exe",
  "resolverConf": "state/unbound.conf",
  "confTemplate": "templates/unbound.conf.in",
  "templateValues": {"listen": "192.168.137.1", "upstream": "8.8.8.8"},
  "exceptionsZonePath": "state/exceptions.rpz",
  "blocksZonePath": "state/blocks.rpz",
  "candidateDir": "state/candidates",
  "commandTimeoutSeconds": 30,
  "confirmTimeoutSeconds": 5,
  "probe": {"host": "192.168.137.1", "port": 53, "blockedName": "blocked.example.test"}
})";

}  // namespace

TEST(ResolverConfigTest, ReadsEveryField) {
  std::string error;
  auto config = ResolverConfig::from_json(kFull, error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->options.unbound, "C:\\Program Files\\Unbound\\unbound.exe");
  EXPECT_EQ(config->options.checkconf, "C:\\Program Files\\Unbound\\unbound-checkconf.exe");
  EXPECT_EQ(config->options.control, "C:\\Program Files\\Unbound\\unbound-control.exe");
  EXPECT_EQ(config->options.resolver_conf, "state/unbound.conf");
  EXPECT_EQ(config->options.conf_template_path, "templates/unbound.conf.in");
  EXPECT_EQ(config->options.template_values.at("listen"), "192.168.137.1");
  EXPECT_EQ(config->options.exceptions_zone, "state/exceptions.rpz");
  EXPECT_EQ(config->options.blocks_zone, "state/blocks.rpz");
  EXPECT_EQ(config->options.candidate_dir, "state/candidates");
  EXPECT_EQ(config->options.command_timeout, std::chrono::seconds(30));
  EXPECT_EQ(config->options.confirm_timeout, std::chrono::seconds(5));
  EXPECT_EQ(config->options.probe_host, "192.168.137.1");
  EXPECT_EQ(config->options.probe_port, 53);
  EXPECT_EQ(config->options.probe_blocked, "blocked.example.test");
}

TEST(ResolverConfigTest, DefaultsApplyToKeysAndTimeoutsAndProbe) {
  const std::string json = R"({
    "unbound": "unbound",
    "unboundCheckconf": "unbound-checkconf",
    "unboundControl": "unbound-control",
    "resolverConf": "unbound.conf",
    "confTemplate": "unbound.conf.in",
    "exceptionsZonePath": "exceptions.rpz",
    "blocksZonePath": "blocks.rpz",
    "candidateDir": "candidates"
  })";
  std::string error;
  auto config = ResolverConfig::from_json(json, error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->options.exceptions_zone_key, "exceptions_zone");
  EXPECT_EQ(config->options.blocks_zone_key, "blocks_zone");
  EXPECT_EQ(config->options.command_timeout, std::chrono::seconds(60));
  EXPECT_EQ(config->options.confirm_timeout, std::chrono::seconds(8));
  EXPECT_TRUE(config->options.probe_host.empty());
  EXPECT_TRUE(config->options.template_values.empty());
}

TEST(ResolverConfigTest, ARequiredPathMissingIsAnError) {
  const std::string json = R"({
    "unbound": "u", "resolverConf": "r", "confTemplate": "t",
    "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "d"
  })";
  std::string error;
  EXPECT_EQ(ResolverConfig::from_json(json, error), nullptr);
  EXPECT_NE(error.find("unboundCheckconf"), std::string::npos) << error;
}

TEST(ResolverConfigTest, APartialProbeIsAnError) {
  const std::string json = R"({
    "unbound": "u", "unboundCheckconf": "c", "unboundControl": "k",
    "resolverConf": "r", "confTemplate": "t",
    "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "d",
    "probe": {"host": "192.168.137.1"}
  })";
  std::string error;
  EXPECT_EQ(ResolverConfig::from_json(json, error), nullptr);
  EXPECT_NE(error.find("probe"), std::string::npos) << error;
}

TEST(ResolverConfigTest, ATemplateValueThatIsNotAStringIsAnError) {
  const std::string json = R"({
    "unbound": "u", "unboundCheckconf": "c", "unboundControl": "k",
    "resolverConf": "r", "confTemplate": "t",
    "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "d",
    "templateValues": {"listen": 1}
  })";
  std::string error;
  EXPECT_EQ(ResolverConfig::from_json(json, error), nullptr);
  EXPECT_NE(error.find("templateValues"), std::string::npos) << error;
}

TEST(ResolverConfigTest, AProbePortOutsideTheRangeIsAnError) {
  const std::string json = R"({
    "unbound": "u", "unboundCheckconf": "c", "unboundControl": "k",
    "resolverConf": "r", "confTemplate": "t",
    "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "d",
    "probe": {"host": "192.168.137.1", "port": 70000, "blockedName": "blocked.example.test"}
  })";
  std::string error;
  EXPECT_EQ(ResolverConfig::from_json(json, error), nullptr);
  EXPECT_NE(error.find("port"), std::string::npos) << error;
}

TEST(ResolverConfigTest, MalformedJsonIsReported) {
  std::string error;
  EXPECT_EQ(ResolverConfig::from_json("{not json", error), nullptr);
  EXPECT_NE(error.find("malformed"), std::string::npos) << error;
}
