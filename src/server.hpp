#ifndef GATEKEEPER_SERVER_HPP
#define GATEKEEPER_SERVER_HPP

#include <initializer_list>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "audit_log.hpp"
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
  void sample_stats(std::string& error);
  void audit(const std::string& event,
             std::initializer_list<std::pair<const char*, const char*>> fields);

  ServiceOptions options_;
  Commander& commander_;
  ResolverManager manager_;
  mutable std::mutex mutex_;
  std::shared_ptr<PolicyDatabase> database_;
  std::unique_ptr<AuditLog> audit_;
  StatsSampler sampler_;
  std::string last_source_;
  bool have_source_ = false;
  ServerState state_ = ServerState::kStopped;
  std::string last_error_;
};

}  // namespace gatekeeper

#endif
