#ifndef GATEKEEPER_RESOLVER_MANAGER_HPP
#define GATEKEEPER_RESOLVER_MANAGER_HPP

#include <cstdint>
#include <mutex>
#include <string>

#include "policy.hpp"
#include "process.hpp"
#include "resolver_activation.hpp"

namespace gatekeeper {

// The lifecycle state of the managed resolver, as the log and the panel report
// it. Transient phases are not states: every call runs to its end under the
// manager's lock before anybody can ask again.
enum class ResolverState : std::uint8_t {
  kStopped,  // not started, or stopped on purpose
  kRunning,  // the control channel answers
  kFailed,   // the last start or recovery did not bring the resolver back
};

// Owns the resolver process and its activations. start launches the resolver
// and waits for its control channel; ensure_running brings a dead resolver
// back with the zone files already in place, because they hold the last
// known-good policy (ADR 0002). activate then runs the full validated
// activation with an increasing serial.
class ResolverManager {
 public:
  ResolverManager(ActivatorOptions options, Commander& commander, ProcessLauncher& launcher,
                  ResolverProbe& probe);

  [[nodiscard]] bool start();
  [[nodiscard]] bool stop();
  [[nodiscard]] bool ensure_running();
  [[nodiscard]] ActivationOutcome activate(const std::shared_ptr<const Policy>& policy);
  // The same, with the policy of every enrolled peer (see ResolverActivator).
  [[nodiscard]] ActivationOutcome activate(const std::shared_ptr<const Policy>& policy,
                                           const std::vector<PeerPolicy>& peers);

  [[nodiscard]] ResolverState state() const;
  [[nodiscard]] const std::string& last_error() const;

 private:
  // Launches the resolver and waits for the control channel. Caller holds the
  // lock. Fills |why| on failure.
  bool launch_and_wait(std::string& why);
  // What ensure_running does, without taking the lock.
  bool ensure_running_locked();

  ActivatorOptions options_;
  Commander& commander_;
  ProcessLauncher& launcher_;
  ResolverProbe& probe_;
  ResolverActivator activator_;
  mutable std::mutex mutex_;
  ResolverState state_ = ResolverState::kStopped;
  std::string last_error_;
  std::uint32_t serial_ = 1;
};

}  // namespace gatekeeper

#endif
