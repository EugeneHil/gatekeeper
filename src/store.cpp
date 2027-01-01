#include "store.hpp"

#include <sqlite3.h>

#include <array>
#include <functional>
#include <mutex>
#include <string_view>
#include <utility>
#include <vector>

namespace gatekeeper {
namespace {

// The schema bookkeeping exists from the start; the versioned migrations only
// add to it. Creating it here keeps schema_version() honest on a fresh file.
const char* kBookkeeping = R"(
CREATE TABLE IF NOT EXISTS gatekeeper_schema (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT    NOT NULL
);
)";

// One migration = one schema version = one transaction. Each entry is one SQL
// statement: sqlite3_prepare_v2 compiles the first statement of a string only,
// so a migration with several of them has to name them one by one.
std::vector<std::vector<std::string>> migrations() {
  static const std::vector<std::vector<std::string>> kMigrations = {
      {
          R"(
CREATE TABLE policies (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    version      INTEGER NOT NULL UNIQUE,
    json         TEXT    NOT NULL,
    active       INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1)),
    activated_at TEXT    NOT NULL DEFAULT ''
);)",
          R"(
CREATE TABLE counters (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_version INTEGER NOT NULL REFERENCES policies (version),
    day            TEXT    NOT NULL,
    allow          INTEGER NOT NULL DEFAULT 0,
    deny           INTEGER NOT NULL DEFAULT 0,
    error          INTEGER NOT NULL DEFAULT 0,
    UNIQUE (policy_version, day)
);)",
      },
      {
          // The enrolled peers (ADR 0007, point 5): the tunnel address, an
          // optional policy version reference (0: the active policy), and
          // the enrolment state.
          R"(
CREATE TABLE peers (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    address        TEXT    NOT NULL UNIQUE,
    policy_version INTEGER NOT NULL DEFAULT 0,
    enrolled       INTEGER NOT NULL DEFAULT 1 CHECK (enrolled IN (0, 1))
);)",
      },
      {
          // The panel's operator password (ADR 0007): the PBKDF2-HMAC-SHA256
          // hash, the per-install random salt and the iteration count. One
          // row; nothing plaintext lands on disk.
          R"(
CREATE TABLE operator_credential (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    salt       BLOB    NOT NULL,
    iterations INTEGER NOT NULL,
    hash       BLOB    NOT NULL
);)",
      },
  };
  return kMigrations;
}

// One prepared statement: binds, steps, and reports the first database error
// it meets into |error|.
class Statement {
 public:
  Statement(sqlite3* db, const std::string& sql, std::string& error) : db_(db) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &handle_, nullptr) != SQLITE_OK) {
      report(error);
    }
  }
  ~Statement() { sqlite3_finalize(handle_); }
  Statement(const Statement&) = delete;
  Statement& operator=(const Statement&) = delete;

  [[nodiscard]] bool ready() const { return handle_ != nullptr; }

  bool bind(int index, const std::string& text) {
    return sqlite3_bind_text(handle_, index, text.c_str(), static_cast<int>(text.size()),
                             SQLITE_TRANSIENT) == SQLITE_OK;
  }
  bool bind(int index, std::int64_t value) {
    return sqlite3_bind_int64(handle_, index, value) == SQLITE_OK;
  }
  // Raw bytes (the operator credential salt and hash), stored as BLOB.
  bool bind_blob(int index, const std::string& bytes) {
    return sqlite3_bind_blob(handle_, index, bytes.data(), static_cast<int>(bytes.size()),
                             SQLITE_TRANSIENT) == SQLITE_OK;
  }

  // The raw handle for column types Statement does not wrap (BLOB columns).
  [[nodiscard]] sqlite3_stmt* handle() const { return handle_; }

  // False on a database error; |done| tells a finished statement from a row.
  bool step(bool& done, std::string& error) {
    const int rc = sqlite3_step(handle_);
    if (rc == SQLITE_ROW) {
      done = false;
      return true;
    }
    done = true;
    if (rc != SQLITE_DONE) {
      report(error);
      return false;
    }
    return true;
  }

  // Steps to completion.
  bool run(std::string& error) {
    bool done = false;
    while (!done) {
      if (!step(done, error)) {
        return false;
      }
    }
    return error.empty();
  }

  [[nodiscard]] std::string text(int column) const {
    const auto* value = sqlite3_column_text(handle_, column);
    return value != nullptr ? reinterpret_cast<const char*>(value) : "";
  }
  [[nodiscard]] std::int64_t integer(int column) const {
    return sqlite3_column_int64(handle_, column);
  }

 private:
  void report(std::string& error) const {
    if (error.empty()) {
      error = sqlite3_errmsg(db_);
    }
  }

  sqlite3* db_;
  sqlite3_stmt* handle_ = nullptr;
};

// BEGIN ... work ... COMMIT, or ROLLBACK when the work failed. Returns whether
// the transaction committed.
bool in_transaction(sqlite3* db, const std::function<bool(std::string&)>& work,
                    std::string& error) {
  if (sqlite3_get_autocommit(db) == 0) {
    return work(error);
  }
  Statement begin(db, "BEGIN IMMEDIATE", error);
  if (!begin.ready() || !begin.run(error)) {
    return false;
  }
  const bool ok = work(error);
  if (!ok) {
    sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    return false;
  }
  Statement finish(db, ok ? "COMMIT" : "ROLLBACK", error);
  if (!finish.ready() || !finish.run(error)) {
    sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    return false;
  }
  if (ok) {
    error.clear();
  } else {
    error = error.empty() ? "the transaction failed" : error;
  }
  return ok;
}

}  // namespace

struct PolicyDatabase::Impl {
  sqlite3* db = nullptr;
  mutable std::recursive_mutex mutex;
};

PolicyDatabase::PolicyDatabase() : impl_(std::make_unique<Impl>()) {}

PolicyDatabase::~PolicyDatabase() {
  if (impl_ != nullptr && impl_->db != nullptr) {
    sqlite3_close(impl_->db);
  }
}

std::shared_ptr<PolicyDatabase> PolicyDatabase::open(const std::string& path, std::string& error) {
  auto database = std::shared_ptr<PolicyDatabase>(new PolicyDatabase());
  const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
  if (sqlite3_open_v2(path.c_str(), &database->impl_->db, flags, nullptr) != SQLITE_OK) {
    error = database->impl_->db != nullptr ? sqlite3_errmsg(database->impl_->db)
                                           : "cannot open " + path;
    return nullptr;
  }
  sqlite3* db = database->impl_->db;
  // Durability first: a crash mid-write leaves a readable database, and an
  // acknowledged activation is on disk.
  {
    Statement wal(db, "PRAGMA journal_mode=WAL", error);
    Statement sync(db, "PRAGMA synchronous=FULL", error);
    if (!wal.ready() || !wal.run(error) || !sync.ready() || !sync.run(error)) {
      error = error.empty() ? "cannot set the durability pragmas" : error;
      return nullptr;
    }
  }
  Statement bookkeeping(db, kBookkeeping, error);
  if (!bookkeeping.ready() || !bookkeeping.run(error)) {
    return nullptr;
  }
  error.clear();
  return database;
}

bool PolicyDatabase::execute(const std::string& sql, std::string& error) {
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db, sql, error);
  if (!statement.ready() || !statement.run(error)) {
    return false;
  }
  error.clear();
  return true;
}

bool PolicyDatabase::add_policy_version(const std::string& json, std::int64_t& version,
                                        std::string& error) {
  version = 0;
  if (json.empty()) {
    error = "cannot store an empty policy";
    return false;
  }
  const std::scoped_lock guard(impl_->mutex);
  const auto work = [this, &json, &version](std::string& work_error) {
    Statement next(impl_->db, "SELECT COALESCE(MAX(version), 0) + 1 FROM policies", work_error);
    Statement insert(impl_->db, "INSERT INTO policies (version, json, active) VALUES (?, ?, 0)",
                     work_error);
    if (!next.ready() || !insert.ready()) {
      return false;
    }
    bool done = true;
    if (!next.step(done, work_error) || done) {
      work_error = work_error.empty() ? "cannot compute the next policy version" : work_error;
      return false;
    }
    version = next.integer(0);
    return insert.bind(1, version) && insert.bind(2, json) && insert.run(work_error);
  };
  if (!in_transaction(impl_->db, work, error)) {
    error = "cannot store the policy version: " + error;
    return false;
  }
  error.clear();
  return true;
}

PolicyRow PolicyDatabase::policy_version(std::int64_t version, std::string& error) const {
  PolicyRow row;
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db,
                      "SELECT version, json, activated_at FROM policies WHERE version = ?", error);
  if (!statement.ready() || !statement.bind(1, version)) {
    error = error.empty() ? "cannot read the policy version" : error;
    return row;
  }
  bool done = true;
  if (!statement.step(done, error)) {
    return row;
  }
  if (done) {
    error.clear();
    return row;
  }
  row.version = statement.integer(0);
  row.json = statement.text(1);
  row.activated_at = statement.text(2);
  error.clear();
  return row;
}

bool PolicyDatabase::save_configuration(const std::function<bool(std::string&)>& work,
                                        std::string& error) {
  const std::scoped_lock guard(impl_->mutex);
  return in_transaction(impl_->db, work, error);
}

bool PolicyDatabase::set_peer(const PeerRow& peer, std::string& error) {
  if (peer.address.empty()) {
    error = "a peer needs a non-empty tunnel address";
    return false;
  }
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(
      impl_->db,
      "INSERT INTO peers (address, policy_version, enrolled) VALUES (?, ?, ?) "
      "ON CONFLICT (address) DO UPDATE SET policy_version = excluded.policy_version, "
      "enrolled = excluded.enrolled",
      error);
  if (!statement.ready() || !statement.bind(1, peer.address) ||
      !statement.bind(2, peer.policy_version) || !statement.bind(3, peer.enrolled ? 1 : 0) ||
      !statement.run(error)) {
    error = error.empty() ? "cannot store the peer" : error;
    return false;
  }
  error.clear();
  return true;
}

std::vector<PeerRow> PolicyDatabase::peers(std::string& error) const {
  std::vector<PeerRow> rows;
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db, "SELECT address, policy_version, enrolled FROM peers ORDER BY id",
                      error);
  if (!statement.ready()) {
    error = error.empty() ? "cannot read the peers" : error;
    return rows;
  }
  while (true) {
    bool done = true;
    if (!statement.step(done, error)) {
      return rows;
    }
    if (done) {
      break;
    }
    PeerRow peer;
    peer.address = statement.text(0);
    peer.policy_version = statement.integer(1);
    peer.enrolled = statement.integer(2) != 0;
    rows.push_back(std::move(peer));
  }
  error.clear();
  return rows;
}

bool PolicyDatabase::remove_peer(const std::string& address, std::string& error) {
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db, "DELETE FROM peers WHERE address = ?", error);
  if (!statement.ready() || !statement.bind(1, address) || !statement.run(error)) {
    error = error.empty() ? "cannot remove the peer" : error;
    return false;
  }
  error.clear();
  return true;
}

int PolicyDatabase::schema_version(std::string& error) const {
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db, "SELECT COALESCE(MAX(version), 0) FROM gatekeeper_schema", error);
  if (!statement.ready()) {
    return 0;
  }
  bool done = true;
  if (!statement.step(done, error)) {
    return 0;
  }
  return static_cast<int>(statement.integer(0));
}

bool PolicyDatabase::migrate(std::string& error) {
  const int current = schema_version(error);
  if (!error.empty()) {
    return false;
  }
  const std::vector<std::vector<std::string>> all_migrations = migrations();
  for (int version = current + 1; version <= static_cast<int>(all_migrations.size()); ++version) {
    const std::scoped_lock guard(impl_->mutex);
    const std::vector<std::string>& statements = all_migrations[version - 1];
    const auto work = [this, &statements, version](std::string& work_error) {
      for (const std::string& sql : statements) {
        Statement apply(impl_->db, sql, work_error);
        if (!apply.ready() || !apply.run(work_error)) {
          return false;
        }
      }
      Statement record(impl_->db,
                       "INSERT INTO gatekeeper_schema (version, applied_at) "
                       "VALUES (?, datetime('now'))",
                       work_error);
      return record.ready() && record.bind(1, version) && record.run(work_error);
    };
    if (!in_transaction(impl_->db, work, error)) {
      std::string message = "migration ";
      message += std::to_string(version);
      message += " failed: ";
      message += error;
      error = std::move(message);
      return false;
    }
    error.clear();
  }
  return true;
}

bool PolicyDatabase::save_policy(const std::string& json, std::string& error) {
  if (json.empty()) {
    error = "cannot store an empty policy";
    return false;
  }
  const std::scoped_lock guard(impl_->mutex);
  const auto work = [this, &json](std::string& work_error) {
    Statement deactivate(impl_->db, "UPDATE policies SET active = 0 WHERE active = 1", work_error);
    Statement next(impl_->db, "SELECT COALESCE(MAX(version), 0) + 1 FROM policies", work_error);
    Statement insert(impl_->db,
                     "INSERT INTO policies (version, json, active, activated_at) "
                     "VALUES (?, ?, 1, datetime('now'))",
                     work_error);
    if (!deactivate.ready() || !next.ready() || !insert.ready()) {
      return false;
    }
    if (!deactivate.run(work_error)) {
      return false;
    }
    bool done = true;
    if (!next.step(done, work_error) || done) {
      work_error = work_error.empty() ? "cannot compute the next policy version" : work_error;
      return false;
    }
    return insert.bind(1, next.integer(0)) && insert.bind(2, json) && insert.run(work_error);
  };
  if (!in_transaction(impl_->db, work, error)) {
    error = "cannot store the policy: " + error;
    return false;
  }
  error.clear();
  return true;
}

PolicyRow PolicyDatabase::latest_policy(std::string& error) const {
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db,
                      "SELECT version, json, activated_at FROM policies "
                      "WHERE active = 1 ORDER BY version DESC LIMIT 1",
                      error);
  PolicyRow row;
  if (!statement.ready()) {
    return row;
  }
  bool done = true;
  if (!statement.step(done, error)) {
    return row;
  }
  if (!done) {
    row.version = statement.integer(0);
    row.json = statement.text(1);
    row.activated_at = statement.text(2);
  }
  error.clear();
  return row;
}

std::vector<PolicyRow> PolicyDatabase::policies(std::string& error) const {
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db,
                      "SELECT version, json, activated_at FROM policies ORDER BY version", error);
  std::vector<PolicyRow> rows;
  if (!statement.ready()) {
    return rows;
  }
  bool done = true;
  while (statement.step(done, error) && !done) {
    PolicyRow row;
    row.version = statement.integer(0);
    row.json = statement.text(1);
    row.activated_at = statement.text(2);
    rows.push_back(std::move(row));
  }
  error.clear();
  return rows;
}

bool PolicyDatabase::add_sample(CounterAction action, const std::string& day, std::string& error,
                                std::int64_t count) {
  // The action decides which column gains the sample. The policy version is
  // the active one; the foreign key turns a missing version into a failure.
  const char* column = "error";
  if (action == CounterAction::kAllow) {
    column = "allow";
  } else if (action == CounterAction::kDeny) {
    column = "deny";
  }
  // The inserted row starts with the sample in its column; a conflict adds one
  // to the column the action names.
  const std::string sql = std::string(
                              "INSERT INTO counters (policy_version, day, allow, deny, error) "
                              "VALUES ((SELECT MAX(version) FROM policies WHERE active = 1), ") +
                          (day.empty() ? "date('now')" : "?") + ", " +
                          (action == CounterAction::kAllow ? std::to_string(count) : "0") + ", " +
                          (action == CounterAction::kDeny ? std::to_string(count) : "0") + ", " +
                          (action == CounterAction::kError ? std::to_string(count) : "0") +
                          ") "
                          "ON CONFLICT (policy_version, day) DO UPDATE SET " +
                          column + " = " + column + " + " + std::to_string(count);
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db, sql, error);
  if (!statement.ready() || (!day.empty() && !statement.bind(1, day)) || !statement.run(error)) {
    error = error.empty() ? "cannot add the sample" : error;
    return false;
  }
  if (sqlite3_changes(impl_->db) == 0) {
    error = "no active policy version to count against";
    return false;
  }
  error.clear();
  return true;
}

bool PolicyDatabase::add_sample(CounterAction action, std::string& error) {
  return add_sample(action, "", error);
}

std::vector<CounterRow> PolicyDatabase::counters(std::string& error) const {
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db,
                      "SELECT day, SUM(allow), SUM(deny), SUM(error) FROM counters "
                      "GROUP BY day ORDER BY day",
                      error);
  std::vector<CounterRow> rows;
  if (!statement.ready()) {
    return rows;
  }
  bool done = true;
  while (statement.step(done, error) && !done) {
    CounterRow row;
    row.day = statement.text(0);
    row.allow = statement.integer(1);
    row.deny = statement.integer(2);
    row.error = statement.integer(3);
    rows.push_back(std::move(row));
  }
  error.clear();
  return rows;
}

bool PolicyDatabase::prune_counters(int days, const std::string& today, std::int64_t& removed,
                                    std::string& error) {
  removed = 0;
  const std::scoped_lock guard(impl_->mutex);
  // SQLite's date() reads a YYYY-MM-DD literal and 'now' alike; a value it
  // cannot read yields NULL, and no day is smaller than that.
  const std::string anchor = today.empty() ? "now" : today;
  Statement statement(impl_->db, "DELETE FROM counters WHERE day < date(?, '-' || ? || ' days')",
                      error);
  if (!statement.ready() || !statement.bind(1, anchor) ||
      !statement.bind(2, static_cast<std::int64_t>(days)) || !statement.run(error)) {
    error = error.empty() ? "cannot prune the counters" : error;
    return false;
  }
  removed = sqlite3_changes(impl_->db);
  error.clear();
  return true;
}

bool PolicyDatabase::prune_counters(int days, std::int64_t& removed, std::string& error) {
  return prune_counters(days, "", removed, error);
}

bool PolicyDatabase::set_operator_credential(const OperatorCredential& credential,
                                             std::string& error) {
  if (credential.salt.empty()) {
    error = "the operator credential needs a salt";
    return false;
  }
  if (credential.hash.empty()) {
    error = "the operator credential needs a hash";
    return false;
  }
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db,
                      "INSERT INTO operator_credential (id, salt, iterations, hash) "
                      "VALUES (1, ?, ?, ?) "
                      "ON CONFLICT (id) DO UPDATE SET salt = excluded.salt, "
                      "iterations = excluded.iterations, hash = excluded.hash",
                      error);
  if (!statement.ready() || !statement.bind_blob(1, credential.salt) ||
      !statement.bind(2, credential.iterations) || !statement.bind_blob(3, credential.hash) ||
      !statement.run(error)) {
    error = error.empty() ? "cannot store the operator credential" : error;
    return false;
  }
  error.clear();
  return true;
}

bool PolicyDatabase::has_operator_credential(std::string& error) const {
  const std::scoped_lock guard(impl_->mutex);
  Statement statement(impl_->db, "SELECT COUNT(*) FROM operator_credential", error);
  bool done = true;
  if (!statement.ready() || !statement.step(done, error) || done) {
    error = error.empty() ? "cannot read the operator credential" : error;
    return false;
  }
  error.clear();
  return statement.integer(0) > 0;
}

OperatorCredential PolicyDatabase::operator_credential(std::string& error) const {
  const std::scoped_lock guard(impl_->mutex);
  OperatorCredential credential;
  Statement statement(impl_->db,
                      "SELECT salt, iterations, hash FROM operator_credential WHERE id = 1", error);
  if (!statement.ready()) {
    error = error.empty() ? "cannot read the operator credential" : error;
    return credential;
  }
  bool done = true;
  if (!statement.step(done, error) || done) {
    return credential;
  }
  if (sqlite3_column_type(statement.handle(), 0) != SQLITE_NULL) {
    const auto* salt = sqlite3_column_blob(statement.handle(), 0);
    const int salt_size = sqlite3_column_bytes(statement.handle(), 0);
    if (salt != nullptr && salt_size > 0) {
      credential.salt.assign(static_cast<const char*>(salt), static_cast<size_t>(salt_size));
    }
    credential.iterations = statement.integer(1);
    const auto* hash = sqlite3_column_blob(statement.handle(), 2);
    const int hash_size = sqlite3_column_bytes(statement.handle(), 2);
    if (hash != nullptr && hash_size > 0) {
      credential.hash.assign(static_cast<const char*>(hash), static_cast<size_t>(hash_size));
    }
  }
  error.clear();
  return credential;
}

}  // namespace gatekeeper
