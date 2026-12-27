#include "service_config.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

using gatekeeper::ServiceConfig;

namespace {

const char* kFull = R"({
  "databasePath": "state/gatekeeper.sqlite",
  "policySourcePath": "state/policy.json",
  "pollSeconds": 10,
  "counterRetentionDays": 14,
  "resolver": {
    "unbound": "unbound",
    "unboundCheckconf": "unbound-checkconf",
    "unboundControl": "unbound-control",
    "resolverConf": "state/unbound.conf",
    "confTemplate": "state/unbound.conf.in",
    "exceptionsZonePath": "state/exceptions.rpz",
    "blocksZonePath": "state/blocks.rpz",
    "candidateDir": "state/candidates",
    "probe": {"host": "192.168.137.1", "port": 53, "blockedName": "blocked.example.test"}
  }
})";

}  // namespace

TEST(ServiceConfigTest, ReadsEveryField) {
  std::string error;
  auto config = ServiceConfig::from_json(kFull, error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->database_path, "state/gatekeeper.sqlite");
  EXPECT_EQ(config->policy_source_path, "state/policy.json");
  EXPECT_EQ(config->poll_seconds, 10);
  EXPECT_EQ(config->counter_retention_days, 14);
  EXPECT_EQ(config->resolver.unbound, "unbound");
  EXPECT_EQ(config->resolver.probe_host, "192.168.137.1");
  EXPECT_EQ(config->resolver.confirm_timeout, std::chrono::seconds(8));
}

TEST(ServiceConfigTest, DefaultsApplyToPollAndRetention) {
  const std::string json = R"({
    "databasePath": "db.sqlite",
    "policySourcePath": "policy.json",
    "resolver": {
      "unbound": "u", "unboundCheckconf": "c", "unboundControl": "k",
      "resolverConf": "r", "confTemplate": "t",
      "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "d"
    }
  })";
  std::string error;
  auto config = ServiceConfig::from_json(json, error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->poll_seconds, 5);
  EXPECT_EQ(config->counter_retention_days, 30);
}

TEST(ServiceConfigTest, APathMissingIsAnError) {
  std::string error;
  EXPECT_EQ(ServiceConfig::from_json(R"({"databasePath": "db.sqlite"})", error), nullptr);
  EXPECT_NE(error.find("policySourcePath"), std::string::npos) << error;
}

TEST(ServiceConfigTest, TheResolverSectionIsRequired) {
  std::string error;
  EXPECT_EQ(ServiceConfig::from_json(R"({"databasePath": "d", "policySourcePath": "p"})", error),
            nullptr);
  EXPECT_NE(error.find("resolver"), std::string::npos) << error;
}

TEST(ServiceConfigTest, ABrokenResolverSectionCarriesItsOwnError) {
  const std::string json = R"({
    "databasePath": "d", "policySourcePath": "p",
    "resolver": {"unbound": "u"}
  })";
  std::string error;
  EXPECT_EQ(ServiceConfig::from_json(json, error), nullptr);
  EXPECT_NE(error.find("unboundCheckconf"), std::string::npos) << error;
}

TEST(ServiceConfigTest, ANonPositivePollIntervalIsAnError) {
  const std::string json = R"({
    "databasePath": "d", "policySourcePath": "p", "pollSeconds": 0,
    "resolver": {
      "unbound": "u", "unboundCheckconf": "c", "unboundControl": "k",
      "resolverConf": "r", "confTemplate": "t",
      "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "dir"
    }
  })";
  std::string error;
  EXPECT_EQ(ServiceConfig::from_json(json, error), nullptr);
  EXPECT_NE(error.find("pollSeconds"), std::string::npos) << error;
}

TEST(ServiceConfigTest, ThePeersSourceIsOptional) {
  std::string error;
  auto config = ServiceConfig::from_json(kFull, error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->peers_source_path, "");

  config = ServiceConfig::from_json(
      std::string(kFull).insert(1, "\n  \"peersSourcePath\": \"state/peers.json\","), error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->peers_source_path, "state/peers.json");

  config = ServiceConfig::from_json(std::string(kFull).insert(1, "\n  \"peersSourcePath\": \"\","),
                                    error);
  EXPECT_EQ(config, nullptr);
  EXPECT_NE(error.find("peersSourcePath"), std::string::npos) << error;
}

TEST(ServiceConfigTest, TheExampleConfigParses) {
  // The template the operator copies has to be a valid service config.
  const std::filesystem::path example =
      std::filesystem::path(__FILE__).parent_path().parent_path().parent_path() /
      "config.example.json";
  std::ifstream in(example, std::ios::binary);
  ASSERT_TRUE(in) << example;
  const std::string json((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  std::string error;
  auto config = ServiceConfig::from_json(json, error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->peers_source_path, "path/to/state/peers.json");
}
