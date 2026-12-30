#include "resolver_manager.hpp"

#include <thread>
#include <utility>

namespace gatekeeper {

ResolverManager::ResolverManager(ActivatorOptions options, Commander& commander,
                                 ProcessLauncher& launcher, ResolverProbe& probe)
    : options_(std::move(options)),
      commander_(commander),
      launcher_(launcher),
      probe_(probe),
      activator_(options_, commander_, probe_) {}

ResolverState ResolverManager::state() const {
  const std::scoped_lock guard(mutex_);
  return state_;
}

const std::string& ResolverManager::last_error() const {
  const std::scoped_lock guard(mutex_);
  return last_error_;
}

bool ResolverManager::launch_and_wait(std::string& why) {
  const std::vector<std::string> arguments{options_.unbound, "-c", options_.resolver_conf};
  if (!launcher_.launch(arguments)) {
    why = "cannot start " + options_.unbound;
    return false;
  }
  const auto deadline = std::chrono::steady_clock::now() + options_.confirm_timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    std::vector<std::string> status{options_.control, "-c", options_.resolver_conf, "status"};
    if (commander_.run(status, options_.command_timeout).exit_code == 0) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  why = "the resolver control channel does not answer after the start";
  return false;
}

bool ResolverManager::start() {
  const std::scoped_lock guard(mutex_);
  const bool running = launch_and_wait(last_error_);
  state_ = running ? ResolverState::kRunning : ResolverState::kFailed;
  if (running) {
    last_error_.clear();
  }
  return running;
}

bool ResolverManager::stop() {
  const std::scoped_lock guard(mutex_);
  std::vector<std::string> command{options_.control, "-c", options_.resolver_conf, "stop"};
  const CommandResult done = commander_.run(command, options_.command_timeout);
  state_ = ResolverState::kStopped;
  return done.exit_code == 0;
}

bool ResolverManager::ensure_running_locked() {
  std::vector<std::string> status{options_.control, "-c", options_.resolver_conf, "status"};
  if (commander_.run(status, options_.command_timeout).exit_code == 0) {
    state_ = ResolverState::kRunning;
    return true;
  }
  // The resolver is gone or deaf. Its zone files hold the last known-good
  // policy, so a restart alone restores it.
  const bool back = launch_and_wait(last_error_);
  state_ = back ? ResolverState::kRunning : ResolverState::kFailed;
  if (back) {
    last_error_.clear();
  }
  return back;
}

bool ResolverManager::ensure_running() {
  const std::scoped_lock guard(mutex_);
  return ensure_running_locked();
}

ActivationOutcome ResolverManager::activate(const std::shared_ptr<const Policy>& policy) {
  return activate(policy, {});
}

ActivationOutcome ResolverManager::activate(const std::shared_ptr<const Policy>& policy,
                                            const std::vector<PeerPolicy>& peers) {
  const std::scoped_lock guard(mutex_);
  if (policy == nullptr) {
    ActivationOutcome outcome;
    outcome.failed_at = ActivationStep::kValidate;
    outcome.detail = "no policy to activate";
    return outcome;
  }
  if (!ensure_running_locked()) {
    ActivationOutcome outcome;
    outcome.failed_at = ActivationStep::kStart;
    outcome.detail = "the resolver is not available: " + last_error_;
    return outcome;
  }
  const ActivationOutcome done = activator_.activate(*policy, peers, serial_);
  if (done.accepted) {
    ++serial_;
  }
  return done;
}

}  // namespace gatekeeper
