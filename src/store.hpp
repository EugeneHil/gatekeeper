#ifndef GATEKEEPER_STORE_HPP
#define GATEKEEPER_STORE_HPP

#include <cstdint>
#include <memory>
#include <functional>
#include <string>
#include <vector>

namespace gatekeeper {

// The aggregate sample kinds the plan names: allowed, blocked and errored
// queries. No query names, no client addresses - aggregates only.
enum class CounterAction : std::uint8_t { kAllow, kDeny, kError };

struct CounterRow {
  std::string day;  // UTC YYYY-MM-DD
  std::int64_t allow = 0;
  std::int64_t deny = 0;
  std::int64_t error = 0;
};

struct PolicyRow {
  std::int64_t version = 0;  // 0 when there is none
  std::string json;
  std::string activated_at;  // UTC timestamp, empty when never activated
};

// One enrolled peer (ADR 0007, point 5): the tunnel address the peer is
// allowed to query from, an optional policy version the peer runs (0: the
// active policy), and the enrolment state.
struct PeerRow {
  std::string address;
  std::int64_t policy_version = 0;
  bool enrolled = true;
};

// The panel's operator password record (ADR 0007): PBKDF2-HMAC-SHA256 over
// the password with a per-install random salt. Raw bytes; no plaintext
// password ever reaches this struct.
struct OperatorCredential {
  std::string salt;
  std::int64_t iterations = 0;
  std::string hash;
};

// The SQLite-backed persistence: forward-only migrations, versioned policies,
// aggregate counters with retention (ADR 0005). One connection per instance;
// the service is the only writer, so a mutex is enough.
class PolicyDatabase {
 public:
  // Opens (and creates) the database file with WAL and full synchronous
  // durability. Null and |error| filled when the file cannot be opened.
  static std::shared_ptr<PolicyDatabase> open(const std::string& path, std::string& error);
  ~PolicyDatabase();

  PolicyDatabase(const PolicyDatabase&) = delete;
  PolicyDatabase& operator=(const PolicyDatabase&) = delete;

  // Applies pending migrations, one transaction each. A failing migration
  // leaves the schema at its previous version and the database readable.
  bool migrate(std::string& error);

  [[nodiscard]] int schema_version(std::string& error) const;

  // Stores the policy JSON as the next version and makes it the active one in
  // a single transaction. Validation happens in the policy layer before this
  // call; the store keeps the text verbatim.
  bool save_policy(const std::string& json, std::string& error);

  // Stores the policy JSON as a version nobody runs yet and reports its
  // number in |version|: a peer's reference (ADR 0007, point 5). The active
  // policy does not move.
  bool add_policy_version(const std::string& json, std::int64_t& version, std::string& error);

  // One stored version, or a row with version 0 and no text when there is none.
  [[nodiscard]] PolicyRow policy_version(std::int64_t version, std::string& error) const;

  // The active policy version, or a row with version 0 when there is none.
  // This is what the service loads after a restart.
  [[nodiscard]] PolicyRow latest_policy(std::string& error) const;

  // Every stored policy version, oldest first.
  [[nodiscard]] std::vector<PolicyRow> policies(std::string& error) const;

  // One aggregate sample for the active policy version on UTC day |day|
  // (YYYY-MM-DD). False when no policy version is active.
  bool add_sample(CounterAction action, const std::string& day, std::string& error,
                  std::int64_t count = 1);
  bool add_sample(CounterAction action, std::string& error);  // day = today (UTC)

  // Aggregates per day across policy versions, oldest first.
  [[nodiscard]] std::vector<CounterRow> counters(std::string& error) const;

  // Deletes the counter rows older than |days| days before the UTC day
  // |today| (YYYY-MM-DD); an empty |today| means now. |removed| counts the
  // rows removed. A |today| that SQLite cannot read removes nothing.
  bool prune_counters(int days, const std::string& today, std::int64_t& removed,
                      std::string& error);
  bool prune_counters(int days, std::int64_t& removed, std::string& error);

  // The panel's operator password record (ADR 0007). One row; a second write
  // replaces it. A credential without a salt or a hash is rejected.
  bool set_operator_credential(const OperatorCredential& credential, std::string& error);
  [[nodiscard]] bool has_operator_credential(std::string& error) const;
  // Empty strings and zero iterations when none is stored yet.
  [[nodiscard]] OperatorCredential operator_credential(std::string& error) const;

  // Runs one SQL statement against the open connection. A test hook; the
  // service goes through the typed methods only.
  bool execute(const std::string& sql, std::string& error);

  // The enrolled peers (ADR 0007, point 5), oldest first. A second write for
  // an address replaces that row. A peer without an address is rejected.
  bool save_configuration(const std::function<bool(std::string&)>& work, std::string& error);
  bool set_peer(const PeerRow& peer, std::string& error);
  [[nodiscard]] std::vector<PeerRow> peers(std::string& error) const;
  bool remove_peer(const std::string& address, std::string& error);

 private:
  PolicyDatabase();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace gatekeeper

#endif
