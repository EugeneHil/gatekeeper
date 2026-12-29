#include "store.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;
using gatekeeper::CounterAction;
using gatekeeper::CounterRow;
using gatekeeper::PolicyDatabase;
using gatekeeper::PolicyRow;

namespace {

std::string unique_db_path(const char* tag) {
  return (fs::temp_directory_path() /
          ("gatekeeper-store-" + std::string(tag) + "-" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".sqlite"))
      .string();
}

}  // namespace

TEST(StoreTest, OpenCreatesTheFileAndMigrateAppliesVersionOneOnce) {
  const std::string path = unique_db_path("v1");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  // A fresh file carries every migration to the current schema version.
  EXPECT_EQ(db->schema_version(error), 2);
  // A second migrate is a no-op.
  ASSERT_TRUE(db->migrate(error)) << error;
  EXPECT_EQ(db->schema_version(error), 2);
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, OpenFailureIsReported) {
  std::string error;
  EXPECT_EQ(PolicyDatabase::open("/no/such/directory/store.sqlite", error), nullptr);
  EXPECT_FALSE(error.empty());
}

TEST(StoreTest, AFailedMigrationLeavesTheSchemaWhereItWas) {
  const std::string path = unique_db_path("rollback");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  // A table with the migration's name already exists, so migration 1 fails.
  ASSERT_TRUE(db->execute("CREATE TABLE policies (id INTEGER)", error)) << error;
  EXPECT_FALSE(db->migrate(error));
  EXPECT_NE(error.find("policies"), std::string::npos) << error;
  EXPECT_EQ(db->schema_version(error), 0);
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, SavePolicyInsertsTheNextVersionAndActivatesItAlone) {
  const std::string path = unique_db_path("policies");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;

  ASSERT_TRUE(db->save_policy(R"({"version":1,"rules":[]})", error)) << error;
  ASSERT_TRUE(db->save_policy(
      R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})", error))
      << error;

  const PolicyRow latest = db->latest_policy(error);
  ASSERT_EQ(latest.version, 2);
  EXPECT_NE(latest.json.find("example.test"), std::string::npos);
  EXPECT_FALSE(latest.activated_at.empty());

  const std::vector<PolicyRow> all = db->policies(error);
  ASSERT_EQ(all.size(), 2U);
  EXPECT_EQ(all[0].version, 1);
  EXPECT_EQ(all[0].json, R"({"version":1,"rules":[]})");
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, TheLastGoodVersionSurvivesARestart) {
  const std::string path = unique_db_path("restart");
  std::string error;
  const std::string json = R"({"version":1,"rules":[{"domain":"example.test","action":"block"}]})";
  {
    auto db = PolicyDatabase::open(path, error);
    ASSERT_NE(db, nullptr) << error;
    ASSERT_TRUE(db->migrate(error)) << error;
    ASSERT_TRUE(db->save_policy(json, error)) << error;
  }  // closed
  auto reopened = PolicyDatabase::open(path, error);
  ASSERT_NE(reopened, nullptr) << error;
  const PolicyRow latest = reopened->latest_policy(error);
  ASSERT_EQ(latest.version, 1);
  EXPECT_EQ(latest.json, json);
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, AnEmptyDatabaseHasNoLatestPolicy) {
  const std::string path = unique_db_path("empty");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  const PolicyRow latest = db->latest_policy(error);
  EXPECT_EQ(latest.version, 0);
  EXPECT_TRUE(latest.json.empty());
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, SamplesAggregatePerDayAndPerPolicyVersion) {
  const std::string path = unique_db_path("counters");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  ASSERT_TRUE(db->save_policy(R"({"version":1,"rules":[]})", error)) << error;

  ASSERT_TRUE(db->add_sample(CounterAction::kAllow, "2026-12-11", error));
  ASSERT_TRUE(db->add_sample(CounterAction::kAllow, "2026-12-11", error));
  ASSERT_TRUE(db->add_sample(CounterAction::kDeny, "2026-12-11", error));
  ASSERT_TRUE(db->add_sample(CounterAction::kError, "2026-12-12", error));

  const std::vector<CounterRow> rows = db->counters(error);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(rows[0].day, "2026-12-11");
  EXPECT_EQ(rows[0].allow, 2);
  EXPECT_EQ(rows[0].deny, 1);
  EXPECT_EQ(rows[0].error, 0);
  EXPECT_EQ(rows[1].day, "2026-12-12");
  EXPECT_EQ(rows[1].error, 1);
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, PruningRemovesOnlyTheDaysBeforeTheRetention) {
  const std::string path = unique_db_path("prune");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  ASSERT_TRUE(db->save_policy(R"({"version":1,"rules":[]})", error)) << error;
  ASSERT_TRUE(db->add_sample(CounterAction::kDeny, "2026-12-01", error));
  ASSERT_TRUE(db->add_sample(CounterAction::kDeny, "2026-12-10", error));
  ASSERT_TRUE(db->add_sample(CounterAction::kDeny, "2026-12-12", error));

  std::int64_t removed = 0;
  ASSERT_TRUE(db->prune_counters(7, "2026-12-12", removed, error)) << error;
  // Seven days before the given today (2026-12-12) cut at 2026-12-05, so only
  // the 2026-12-01 row goes.
  EXPECT_EQ(removed, 1);

  const std::vector<CounterRow> rows = db->counters(error);
  ASSERT_EQ(rows.size(), 2U);
  EXPECT_EQ(rows[0].day, "2026-12-10");
  EXPECT_EQ(rows[1].day, "2026-12-12");
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, PruningKeepsTheCutOffDayItself) {
  const std::string path = unique_db_path("prune-edge");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  ASSERT_TRUE(db->save_policy(R"({"version":1,"rules":[]})", error)) << error;
  ASSERT_TRUE(db->add_sample(CounterAction::kDeny, "2026-12-04", error));
  ASSERT_TRUE(db->add_sample(CounterAction::kDeny, "2026-12-05", error));

  std::int64_t removed = 0;
  ASSERT_TRUE(db->prune_counters(7, "2026-12-12", removed, error)) << error;
  // The cut-off is 2026-12-05: the retention keeps that day and drops the one
  // before it.
  EXPECT_EQ(removed, 1);

  const std::vector<CounterRow> rows = db->counters(error);
  ASSERT_EQ(rows.size(), 1U);
  EXPECT_EQ(rows[0].day, "2026-12-05");
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, PruningWithAnUnreadableTodayRemovesNothing) {
  const std::string path = unique_db_path("prune-bad-day");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  ASSERT_TRUE(db->save_policy(R"({"version":1,"rules":[]})", error)) << error;
  ASSERT_TRUE(db->add_sample(CounterAction::kDeny, "2026-12-01", error));

  std::int64_t removed = 0;
  ASSERT_TRUE(db->prune_counters(7, "not-a-day", removed, error)) << error;
  // No cut-off can be computed, so nothing is older than it.
  EXPECT_EQ(removed, 0);
  EXPECT_EQ(db->counters(error).size(), 1U);
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, AddSampleWithoutAPolicyVersionIsRejected) {
  const std::string path = unique_db_path("nosample");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  EXPECT_FALSE(db->add_sample(CounterAction::kAllow, "2026-12-12", error));
  EXPECT_NE(error.find("policy"), std::string::npos) << error;
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, MigrationTwoStoresTheOperatorCredential) {
  const std::string path = unique_db_path("credential");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;
  // The panel's operator password record (ADR 0007) is schema version two.
  EXPECT_EQ(db->schema_version(error), 2);
  EXPECT_FALSE(db->has_operator_credential(error)) << error;

  gatekeeper::OperatorCredential credential;
  credential.salt = std::string(
      "\x01\x02\x03\x04\x05\x06\x07\x08"
      "\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
      16);
  credential.iterations = 200000;
  credential.hash.assign(32, '\xab');
  ASSERT_TRUE(db->set_operator_credential(credential, error)) << error;
  EXPECT_TRUE(db->has_operator_credential(error)) << error;

  const gatekeeper::OperatorCredential stored = db->operator_credential(error);
  ASSERT_EQ(error, "");
  EXPECT_EQ(stored.salt, credential.salt);
  EXPECT_EQ(stored.iterations, credential.iterations);
  EXPECT_EQ(stored.hash, credential.hash);

  // A second write replaces the single row instead of adding one.
  credential.iterations = 210000;
  ASSERT_TRUE(db->set_operator_credential(credential, error)) << error;
  EXPECT_EQ(db->operator_credential(error).iterations, 210000);
  std::error_code ec;
  fs::remove(path, ec);
}

TEST(StoreTest, AnOperatorCredentialWithoutSaltOrHashIsRejected) {
  const std::string path = unique_db_path("credential-bad");
  std::string error;
  auto db = PolicyDatabase::open(path, error);
  ASSERT_NE(db, nullptr) << error;
  ASSERT_TRUE(db->migrate(error)) << error;

  gatekeeper::OperatorCredential credential;
  credential.iterations = 200000;
  credential.hash.assign(32, '\xab');
  EXPECT_FALSE(db->set_operator_credential(credential, error));
  EXPECT_NE(error.find("salt"), std::string::npos) << error;

  error.clear();
  credential.salt.assign(16, '\x01');
  credential.hash.clear();
  EXPECT_FALSE(db->set_operator_credential(credential, error));
  EXPECT_NE(error.find("hash"), std::string::npos) << error;
  std::error_code ec;
  fs::remove(path, ec);
}
