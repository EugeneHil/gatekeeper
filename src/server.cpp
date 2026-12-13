#include "server.hpp"

#include <fstream>
#include <iterator>
#include <utility>

namespace gatekeeper {
namespace {

std::string read_file_or_empty(const std::string& path, bool& readable) {
  std::ifstream in(path, std::ios::binary);
  readable = static_cast<bool>(in);
  if (!readable) {
    return "";
  }
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::shared_ptr<const Policy> parse_policy(const std::string& json, std::string& error) {
  if (json.empty()) {
    return nullptr;
  }
  return Policy::from_json(json, error);
}

}  // namespace

GatekeeperServer::GatekeeperServer(ServiceOptions options, Commander& commander,
                                   ProcessLauncher& launcher, ResolverProbe& probe)
    : options_(std::move(options)),
      commander_(commander),
      manager_(options_.resolver, commander, launcher, probe) {}

ServerState GatekeeperServer::state() const {
  const std::scoped_lock guard(mutex_);
  return state_;
}

const std::string& GatekeeperServer::last_error() const {
  const std::scoped_lock guard(mutex_);
  return last_error_;
}

std::shared_ptr<const Policy> GatekeeperServer::recover_policy(std::string& error,
                                                               bool& from_source,
                                                               std::string& source_text) {
  from_source = false;
  // The database is the source of truth: whatever a crash did to the zone
  // files, this is the policy the operator last accepted.
  const PolicyRow persisted = database_->latest_policy(error);
  if (!error.empty()) {
    return nullptr;
  }
  if (persisted.version != 0) {
    std::string parse_error;
    auto policy = parse_policy(persisted.json, parse_error);
    if (policy != nullptr) {
      return policy;
    }
    // A corrupted row falls back to the source; the error says what was lost.
    error =
        "the persisted policy no longer parses (" + parse_error + "); falling back to the source";
  }

  bool readable = false;
  source_text = read_file_or_empty(options_.policy_source_path, readable);
  if (!readable) {
    if (error.empty()) {
      error = "no policy yet: the service runs forward-only until the policy source holds one";
    }
    source_text.clear();
    return nullptr;
  }
  std::string parse_error;
  auto policy = parse_policy(source_text, parse_error);
  if (policy == nullptr) {
    source_text.clear();
  }
  if (policy == nullptr) {
    if (error.empty()) {
      error = "the policy source is invalid (" + parse_error + "); forward-only until it is fixed";
    }
    return nullptr;
  }
  from_source = true;
  return policy;
}

bool GatekeeperServer::start(std::string& error) {
  const std::scoped_lock guard(mutex_);
  database_ = PolicyDatabase::open(options_.database_path, error);
  if (database_ == nullptr) {
    state_ = ServerState::kFailed;
    last_error_ = error;
    return false;
  }
  if (!database_->migrate(error)) {
    state_ = ServerState::kFailed;
    last_error_ = error;
    return false;
  }
  std::int64_t pruned = 0;
  if (!database_->prune_counters(options_.counter_retention_days, pruned, error)) {
    // Retention is housekeeping; a failure there must not stop the service.
    error.clear();
  }

  std::string boot_detail;
  std::string source_text;
  bool from_source = false;
  const std::shared_ptr<const Policy> policy =
      recover_policy(boot_detail, from_source, source_text);
  if (policy != nullptr) {
    const ActivationOutcome done = manager_.activate(policy);
    if (!done.accepted) {
      state_ = ServerState::kFailed;
      last_error_ = "cannot recover the policy on the resolver: " + done.detail;
      error = last_error_;
      return false;
    }
    if (from_source) {
      // First boot from the source: it becomes the persisted version the next
      // start recovers.
      boot_detail.clear();
      if (!database_->save_policy(source_text, boot_detail)) {
        state_ = ServerState::kFailed;
        last_error_ = "the policy is in force but was not persisted: " + boot_detail;
        error = last_error_;
        return false;
      }
    }
  }
  last_source_ = source_text;
  have_source_ = !source_text.empty();
  state_ = ServerState::kRunning;
  last_error_ = boot_detail;
  error = boot_detail;
  if (!options_.audit_path.empty()) {
    audit_ = std::make_unique<AuditLog>(options_.audit_path);
  }
  audit("service.started", {{"policy", policy != nullptr ? "active" : "forward-only"}});
  if (policy != nullptr) {
    audit("policy.activated", {{"source", "recovery"}});
  }
  sample_stats(error);
  return true;
}

void GatekeeperServer::audit(const std::string& event,
                             std::initializer_list<std::pair<const char*, const char*>> fields) {
  // The trail must never stop the service: an unwritable audit file costs the
  // entry, not the run.
  if (audit_ == nullptr) {
    return;
  }
  std::error_code ec;
  audit_->record(event, fields, ec);
}

void GatekeeperServer::sample_stats(std::string& error) {
  if (options_.resolver.control.empty() || options_.resolver.resolver_conf.empty()) {
    return;
  }
  std::vector<std::string> command{
      options_.resolver.control,
      "-c",
      options_.resolver.resolver_conf,
      "stats_noreset",
  };
  const CommandResult done = commander_.run(command, options_.resolver.command_timeout);
  if (done.exit_code != 0) {
    error = error.empty() ? "the resolver statistics are not readable: " + done.output : error;
    return;
  }
  for (const auto& [action, count] : sampler_.absorb(done.output)) {
    for (std::int64_t i = 0; i < count; ++i) {
      if (!database_->add_sample(action, error)) {
        return;  // Counting must never break the run; the next poll retries.
      }
    }
  }
}

bool GatekeeperServer::poll(std::string& error) {
  const std::scoped_lock guard(mutex_);
  error.clear();
  if (state_ != ServerState::kRunning) {
    error = "the server is not running";
    return false;
  }

  bool changed = false;
  bool readable = false;
  const std::string source = read_file_or_empty(options_.policy_source_path, readable);
  if (readable) {
    changed = !have_source_ || source != last_source_;
  }
  if (changed) {
    std::string parse_error;
    const auto policy = parse_policy(source, parse_error);
    if (policy == nullptr) {
      error =
          "the policy source is invalid (" + parse_error + "); the last good policy stays active";
      last_error_ = error;
      audit("policy.rejected", {{"reason", "invalid source"}});
      sample_stats(error);
      return false;
    }
    // Resolver first, persistence second: a refused update never becomes the
    // version a restart would boot.
    const ActivationOutcome done = manager_.activate(policy);
    if (!done.accepted) {
      error = "the policy change was not applied: " + done.detail;
      last_error_ = error;
      audit("policy.rejected", {{"reason", "resolver refused"}});
      sample_stats(error);
      return false;
    }
    if (!database_->save_policy(source, error)) {
      error = "the policy is in force but was not persisted: " + error;
      last_error_ = error;
      audit("policy.rejected", {{"reason", "store refused"}});
      sample_stats(error);
      return false;
    }
    audit("policy.activated", {{"source", "operator"}});
    last_source_ = source;
    have_source_ = true;
    last_error_.clear();
  }

  sample_stats(error);
  if (error.empty()) {
    last_error_.clear();
  }
  return error.empty();
}

bool GatekeeperServer::shutdown(std::string& error) {
  const std::scoped_lock guard(mutex_);
  sample_stats(error);
  audit("service.stopped", {});
  database_.reset();
  audit_.reset();
  state_ = ServerState::kStopped;
  error.clear();
  return true;
}

}  // namespace gatekeeper
