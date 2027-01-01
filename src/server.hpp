#ifndef GATEKEEPER_SERVER_HPP
#define GATEKEEPER_SERVER_HPP

#include <chrono>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "audit_log.hpp"
#include "peer_source.hpp"
#include "policy.hpp"
#include "process.hpp"
#include "resolver_activation.hpp"
#include "resolver_manager.hpp"
#include "stats_sampler.hpp"
#include "store.hpp"

namespace gatekeeper {

enum class ServerState : std::uint8_t {
  kStopped,
  kRunning,
  kFailed,
};

// The service options: where the state lives and how the resolver is driven.
// The resolver section matches the resolver config; see config.example.json.
struct ServiceOptions {
  std::string database_path;
  std::string policy_source_path;
  // The enrolled peers and their policies (ADR 0007, point 5): a JSON array
  // of {"address", "policy"} objects, policy being a policy document or
  // "active" for the resolver's own policy. Empty: none are read.
  std::string peers_source_path;
  std::string audit_path;  // empty: no audit trail is written
  int counter_retention_days = 30;
  ActivatorOptions resolver;
};

// The GatekeeperServer lifecycle: open the database, recover the last good
// policy, keep the resolver in a working state, and apply operator changes
// from the policy source atomically. The server is poll-driven and holds no
// threads: the daemon loop calls poll() on an interval and shutdown() on its
// way out. Shutting down leaves the resolver serving its last known-good
// policy; DNS must not vanish because the manager stopped.
//
// Recovery: the database, not the zone files on disk, is the source of truth.
// A start re-renders the zones from the persisted policy and brings the
// resolver back, whatever a crash left behind. A changed source is activated
// on the resolver first and persisted only after the activation is accepted,
// so a refused update never becomes the version a restart would boot.
class GatekeeperServer {
 public:
  GatekeeperServer(ServiceOptions options, Commander& commander, ProcessLauncher& launcher,
                   ResolverProbe& probe);

  // Opens the database, applies migrations, recovers the policy and starts
  // the resolver. |error| says "forward-only" when no policy exists yet; that
  // still counts as started, because forwarding without blocks is the honest
  // fail-open behaviour of the policy engine.
  [[nodiscard]] bool start(std::string& error);

  // One scheduler tick: apply the policy source if it changed, then read the
  // resolver statistics into the counters. False when something needs
  // attention; |error| carries what happened and the server keeps running.
  [[nodiscard]] bool poll(std::string& error);

  // Stops watching. The resolver keeps serving; see the class comment.
  [[nodiscard]] bool shutdown(std::string& error);

  [[nodiscard]] ServerState state() const;
  [[nodiscard]] const std::string& last_error() const;

 private:
  // The policy to run at boot: the persisted one, else the source, else none.
  std::shared_ptr<const Policy> recover_policy(std::string& error, bool& from_source,
                                               std::string& source_text);
  // The peers to run at boot: the source when it reads and parses, else the
  // database. A source that differs from the database is persisted. |error|
  // collects what was left out or kept; false only when the database fails.
  bool recover_peers(std::string& error);
  // The changed peers source, when it changed and parses; false with |error|
  // when it changed into something invalid.
  bool read_peers_change(std::vector<PeerSpec>& specs, std::string& text, bool& changed,
                         std::string& error);
  // One activation for a changed policy, a changed peer set or both, then the
  // persistence of what the resolver accepted.
  bool apply_change(const std::string& source, std::shared_ptr<const Policy> policy,
                    bool policy_changed, const std::vector<PeerSpec>& specs,
                    const std::string& peers_text, bool peers_changed, std::string& error);
  // Stores the peers of |specs| and drops every stored peer not in it.
  bool persist_peers(const std::vector<PeerSpec>& specs, std::string& error);
  // The specs as the activator takes them: a peer on "active" runs |active|.
  [[nodiscard]] std::vector<PeerPolicy> peer_policies(
      const std::shared_ptr<const Policy>& active) const;
  void sample_stats(std::string& error);
  void audit(const std::string& event,
             std::initializer_list<std::pair<const char*, const char*>> fields);

  ServiceOptions options_;
  Commander& commander_;
  ResolverManager manager_;
  std::chrono::steady_clock::time_point retry_after_{};
  bool pending_peers_ = false;
  mutable std::mutex mutex_;
  std::shared_ptr<PolicyDatabase> database_;
  std::unique_ptr<AuditLog> audit_;
  StatsSampler sampler_;
  std::string last_source_;
  bool have_source_ = false;
  std::shared_ptr<const Policy> current_policy_;  // null until the first policy
  std::vector<PeerSpec> peers_;                   // the peers in force
  std::string last_peers_source_;
  bool have_peers_source_ = false;
  ServerState state_ = ServerState::kStopped;
  std::string last_error_;
};

}  // namespace gatekeeper

#endif
