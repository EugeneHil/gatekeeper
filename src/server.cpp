#include "server.hpp"

#include <fstream>
#include <iterator>
#include <map>
#include <nlohmann/json.hpp>
#include <utility>

namespace gatekeeper {
namespace {

// The resolver's own policy until the operator writes one: no rule, so the
// forward-only behaviour of the policy engine.
std::shared_ptr<const Policy> empty_policy() {
  std::string ignored;
  return Policy::from_json(R"({"version":1,"rules":[]})", ignored);
}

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

// The peers the database holds, by address: an empty text for a peer on the
// active policy, else the policy document it references.
bool stored_peers(PolicyDatabase& database, std::map<std::string, std::string>& stored,
                  std::string& error) {
  std::string read_error;
  const std::vector<PeerRow> rows = database.peers(read_error);
  if (!read_error.empty()) {
    error = read_error;
    return false;
  }
  for (const PeerRow& row : rows) {
    if (row.policy_version == 0) {
      stored[row.address] = "";
      continue;
    }
    const PolicyRow version = database.policy_version(row.policy_version, read_error);
    if (!read_error.empty()) {
      error = read_error;
      return false;
    }
    stored[row.address] = version.json;
  }
  return true;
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
      // Compare the first poll against the recovered policy, even when the
      // source was unavailable during startup.
      source_text = persisted.json;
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

bool GatekeeperServer::recover_peers(std::string& error) {
  // The source wins when it reads and parses; the database is what a crash
  // cannot take away. A source that broke keeps the last good peers.
  std::vector<PeerSpec> specs;
  bool valid = false;
  std::string text;
  if (!options_.peers_source_path.empty()) {
    bool readable = false;
    text = read_file_or_empty(options_.peers_source_path, readable);
    if (readable) {
      std::string parse_error;
      valid = parse_peers_source(text, specs, parse_error);
      if (!valid) {
        error =
            "the peers source is invalid (" + parse_error + "); the last good peers stay in force";
      }
    }
    last_peers_source_ = text;
    have_peers_source_ = readable;
  }

  std::map<std::string, std::string> stored;
  if (!stored_peers(*database_, stored, error)) {
    return false;
  }
  if (valid) {
    bool same = stored.size() == specs.size();
    for (const PeerSpec& spec : specs) {
      const auto found = stored.find(spec.address);
      same = same && found != stored.end() && found->second == spec.policy_json;
    }
    pending_peers_ = !same;
    peers_ = std::move(specs);
    return true;
  }
  for (const auto& [address, policy_json] : stored) {
    PeerSpec spec;
    spec.address = address;
    if (!policy_json.empty()) {
      std::string parse_error;
      spec.policy_json = policy_json;
      spec.policy = parse_policy(policy_json, parse_error);
      if (spec.policy == nullptr) {
        // Left out: the resolver then treats the address as unknown, which
        // resolves freely rather than under a policy nobody can read.
        std::string note = std::string(error.empty() ? "" : "; ") + "the policy of peer ";
        note += address;
        note += " no longer parses (" + parse_error + "); the peer is left out";
        error += note;
        continue;
      }
    }
    peers_.push_back(std::move(spec));
  }
  return true;
}

bool GatekeeperServer::persist_peers(const std::vector<PeerSpec>& specs, std::string& error) {
  std::map<std::string, std::int64_t> addresses;
  for (const PeerSpec& spec : specs) {
    PeerRow row;
    row.address = spec.address;
    if (!spec.policy_json.empty() &&
        !database_->add_policy_version(spec.policy_json, row.policy_version, error)) {
      return false;
    }
    if (!database_->set_peer(row, error)) {
      return false;
    }
    addresses[spec.address] = row.policy_version;
  }
  const std::vector<PeerRow> rows = database_->peers(error);
  if (!error.empty()) {
    return false;
  }
  for (const PeerRow& row : rows) {
    if (addresses.find(row.address) == addresses.end() &&
        !database_->remove_peer(row.address, error)) {
      return false;
    }
  }
  error.clear();
  return true;
}

std::vector<PeerPolicy> GatekeeperServer::peer_policies(
    const std::shared_ptr<const Policy>& active) const {
  std::vector<PeerPolicy> peers;
  peers.reserve(peers_.size());
  for (const PeerSpec& spec : peers_) {
    peers.push_back({spec.address, spec.policy != nullptr ? spec.policy : active});
  }
  return peers;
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
  if (!recover_peers(boot_detail)) {
    state_ = ServerState::kFailed;
    last_error_ = boot_detail;
    error = boot_detail;
    return false;
  }
  if (policy != nullptr || !peers_.empty()) {
    // With no policy yet and enrolled peers, the resolver's own pair is empty
    // and the peers still get theirs.
    const std::shared_ptr<const Policy> to_run = policy != nullptr ? policy : empty_policy();
    const ActivationOutcome done = manager_.activate(to_run, peer_policies(to_run));
    if (!done.accepted) {
      state_ = ServerState::kFailed;
      last_error_ = "cannot recover the policy on the resolver: " + done.detail;
      error = last_error_;
      return false;
    }
    current_policy_ = policy;
  }
  if (from_source || pending_peers_) {
    if (!database_->save_configuration(
            [&](std::string& failure) {
              return (!from_source || database_->save_policy(source_text, failure)) &&
                     (!pending_peers_ || persist_peers(peers_, failure));
            },
            error)) {
      state_ = ServerState::kFailed;
      last_error_ = error;
      return false;
    }
    pending_peers_ = false;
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
  if (!peers_.empty()) {
    audit("peers.activated", {{"source", "recovery"}});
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
  auto next = sampler_;
  const auto delta = next.absorb(done.output);
  if (delta.empty()) {
    sampler_ = std::move(next);
    return;
  }
  std::string failure;
  if (database_->save_configuration(
          [&](std::string& detail) {
            for (const auto& [action, count] : delta) {
              if (count > 0 && !database_->add_sample(action, "", detail, count)) {
                return false;
              }
            }
            return true;
          },
          failure)) {
    sampler_ = std::move(next);
  } else if (error.empty()) {
    error = failure;
  }
}

bool GatekeeperServer::read_peers_change(std::vector<PeerSpec>& specs, std::string& text,
                                         bool& changed, std::string& error) {
  changed = false;
  if (options_.peers_source_path.empty()) {
    return true;
  }
  bool readable = false;
  text = read_file_or_empty(options_.peers_source_path, readable);
  if (!readable) {
    return true;
  }
  changed = !have_peers_source_ || text != last_peers_source_;
  if (!changed) {
    return true;
  }
  std::string parse_error;
  if (parse_peers_source(text, specs, parse_error)) {
    return true;
  }
  error = "the peers source is invalid (" + parse_error + "); the last good peers stay in force";
  return false;
}

bool GatekeeperServer::apply_change(const std::string& source, std::shared_ptr<const Policy> policy,
                                    bool policy_changed, const std::vector<PeerSpec>& specs,
                                    const std::string& peers_text, bool peers_changed,
                                    std::string& error) {
  // With no policy yet, the resolver's own pair is empty and the peers still
  // get theirs.
  const std::shared_ptr<const Policy> to_run = policy_changed ? policy : current_policy_;
  const std::shared_ptr<const Policy> for_peers = to_run != nullptr ? to_run : empty_policy();
  std::vector<PeerPolicy> to_run_peers;
  if (peers_changed) {
    to_run_peers.reserve(specs.size());
    for (const PeerSpec& spec : specs) {
      to_run_peers.push_back({spec.address, spec.policy != nullptr ? spec.policy : for_peers});
    }
  } else {
    to_run_peers = peer_policies(for_peers);
  }
  // Resolver first, persistence second: a refused update never becomes the
  // version a restart would boot.
  const ActivationOutcome done = manager_.activate(for_peers, to_run_peers);
  if (!done.accepted) {
    error = "the change was not applied: " + done.detail;
    last_error_ = error;
    audit("policy.rejected", {{"reason", "resolver refused"}});
    sample_stats(error);
    return false;
  }
  if (!database_->save_configuration(
          [&](std::string& failure) {
            return (!policy_changed || database_->save_policy(source, failure)) &&
                   (!peers_changed || persist_peers(specs, failure));
          },
          error)) {
    const auto previous = current_policy_ ? current_policy_ : empty_policy();
    const auto restored = manager_.activate(previous, peer_policies(previous));
    if (!restored.accepted) {
      state_ = ServerState::kFailed;
      error += "; rollback failed: " + restored.detail;
    }
    last_error_ = error;
    audit("policy.rejected", {{"reason", "store refused"}});
    return false;
  }
  if (policy_changed) {
    audit("policy.activated", {{"source", "operator"}});
    last_source_ = source;
    have_source_ = true;
    current_policy_ = std::move(policy);
  }
  if (peers_changed) {
    audit("peers.activated", {{"source", "operator"}});
    peers_ = specs;
    last_peers_source_ = peers_text;
    have_peers_source_ = true;
  }
  last_error_.clear();
  return true;
}

bool GatekeeperServer::poll(std::string& error) {
  const std::scoped_lock guard(mutex_);
  error.clear();
  if (state_ != ServerState::kRunning) {
    error = "the server is not running";
    return false;
  }

  if (std::chrono::steady_clock::now() < retry_after_ || !manager_.ensure_running()) {
    if (std::chrono::steady_clock::now() >= retry_after_) {
      retry_after_ = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    }
    error = last_error_ = "resolver unavailable";
    return false;
  }

  // What changed since the last tick: the policy, the peers, or both. They go
  // to the resolver in one activation, so no view disagrees with the rest.
  bool readable = false;
  const std::string source = read_file_or_empty(options_.policy_source_path, readable);
  const bool policy_changed = readable && (!have_source_ || source != last_source_);
  std::vector<PeerSpec> specs;
  std::string peers_text;
  bool peers_changed = false;
  if (!read_peers_change(specs, peers_text, peers_changed, error)) {
    last_error_ = error;
    audit("peers.rejected", {{"reason", "invalid source"}});
    sample_stats(error);
    return false;
  }
  std::shared_ptr<const Policy> policy;
  if (policy_changed) {
    std::string parse_error;
    policy = parse_policy(source, parse_error);
    if (policy == nullptr) {
      error =
          "the policy source is invalid (" + parse_error + "); the last good policy stays active";
      last_error_ = error;
      audit("policy.rejected", {{"reason", "invalid source"}});
      sample_stats(error);
      return false;
    }
  }
  if ((policy_changed || peers_changed) &&
      !apply_change(source, policy, policy_changed, specs, peers_text, peers_changed, error)) {
    return false;
  }

  last_error_.clear();
  sample_stats(last_error_);
  return true;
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
