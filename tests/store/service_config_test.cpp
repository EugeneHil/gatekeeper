#include "service_config.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>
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

TEST(ServiceConfigTest, ThePanelSectionIsOptional) {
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
  // Without a panel section the panel is off.
  EXPECT_TRUE(config->panel.bind_address.empty());
}

TEST(ServiceConfigTest, ThePanelSectionCarriesBindPortAndStateDir) {
  const std::string json = R"({
    "databasePath": "state/gatekeeper.sqlite",
    "policySourcePath": "state/policy.json",
    "auditPath": "state/audit.jsonl",
    "panel": {"bind": "192.168.137.1", "port": 9444, "stateDir": "state/panel"},
    "resolver": {
      "unbound": "u", "unboundCheckconf": "c", "unboundControl": "k",
      "resolverConf": "r", "confTemplate": "t",
      "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "d"
    }
  })";
  std::string error;
  auto config = ServiceConfig::from_json(json, error);
  ASSERT_NE(config, nullptr) << error;
  EXPECT_EQ(config->panel.bind_address, "192.168.137.1");
  EXPECT_EQ(config->panel.port, 9444);
  EXPECT_EQ(config->panel.state_dir, "state/panel");
  // The panel shares the service's state: same database, same policy source,
  // same audit trail.
  EXPECT_EQ(config->panel.database_path, "state/gatekeeper.sqlite");
  EXPECT_EQ(config->panel.policy_source_path, "state/policy.json");
  EXPECT_EQ(config->panel.audit_path, "state/audit.jsonl");
}

TEST(ServiceConfigTest, ThePanelSectionValidatesItsOwnFields) {
  const std::string base = R"({
    "databasePath": "db.sqlite",
    "policySourcePath": "policy.json",
    "resolver": {
      "unbound": "u", "unboundCheckconf": "c", "unboundControl": "k",
      "resolverConf": "r", "confTemplate": "t",
      "exceptionsZonePath": "e", "blocksZonePath": "b", "candidateDir": "d"
    },
    "panel": %s
  })";

  std::string error;
  char not_object[512];
  std::snprintf(not_object, sizeof(not_object), base.c_str(), "12");
  EXPECT_EQ(ServiceConfig::from_json(not_object, error), nullptr);
  EXPECT_NE(error.find("panel"), std::string::npos) << error;
  error.clear();

  char buffer[512];
  std::snprintf(buffer, sizeof(buffer), base.c_str(), R"({"port": 9444, "stateDir": "s"})");
  EXPECT_EQ(ServiceConfig::from_json(buffer, error), nullptr);
  EXPECT_NE(error.find("bind"), std::string::npos) << error;

  error.clear();
  std::snprintf(buffer, sizeof(buffer), base.c_str(),
                R"({"bind": "192.168.137.1", "port": 70000, "stateDir": "s"})");
  EXPECT_EQ(ServiceConfig::from_json(buffer, error), nullptr);
  EXPECT_NE(error.find("port"), std::string::npos) << error;

  error.clear();
  std::snprintf(buffer, sizeof(buffer), base.c_str(), R"({"bind": "192.168.137.1"})");
  EXPECT_EQ(ServiceConfig::from_json(buffer, error), nullptr);
  EXPECT_NE(error.find("stateDir"), std::string::npos) << error;
}
