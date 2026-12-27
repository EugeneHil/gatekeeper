#include "resolver_activation.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <regex>
#include <thread>
#include <utility>

#include "conf_template.hpp"
#include "fs_util.hpp"
#include "peer_views.hpp"
#include "rpz_render.hpp"

namespace gatekeeper {
namespace {

namespace fs = std::filesystem;

ZoneBackup read_backup(const fs::path& path) {
  ZoneBackup backup;
  std::error_code ec;
  backup.existed = fs::exists(path, ec);
  if (!backup.existed) {
    return backup;
  }
  std::ifstream in(path, std::ios::binary);
  backup.content.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  return backup;
}

std::string tidy(const std::string& text) {
  std::string tidied;
  for (const char c : text) {
    const bool blank = c == ' ' || c == '\t' || c == '\n' || c == '\r';
    if (blank) {
      if (!tidied.empty() && tidied.back() != ' ') {
        tidied.push_back(' ');
      }
    } else {
      tidied.push_back(c);
    }
  }
  while (!tidied.empty() && tidied.back() == ' ') {
    tidied.pop_back();
  }
  return tidied;
}

}  // namespace

bool checkconf_accepted(int exit_code, const std::string& output) {
  static const std::regex report(R"(\b(error|warning): )");
  return exit_code == 0 && !std::regex_search(output, report);
}

ResolverActivator::ResolverActivator(ActivatorOptions options, Commander& commander,
                                     ResolverProbe& probe)
    : options_(std::move(options)), commander_(commander), probe_(probe) {}

CommandResult ResolverActivator::control_command(const std::vector<std::string>& arguments) const {
  std::vector<std::string> command{options_.control, "-c", options_.resolver_conf};
  command.insert(command.end(), arguments.begin(), arguments.end());
  return commander_.run(command, options_.command_timeout);
}

bool ResolverActivator::wait_for_control() const {
  const auto deadline = std::chrono::steady_clock::now() + options_.confirm_timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (control_command({"status"}).exit_code == 0) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  return false;
}

bool ResolverActivator::probe_confirms_block(std::string& observed) const {
  const auto deadline = std::chrono::steady_clock::now() + options_.confirm_timeout;
  while (true) {
    const DnsAnswer answer =
        probe_.query_a(options_.probe_host, options_.probe_port, options_.probe_blocked, false,
                       std::chrono::milliseconds(1000));
    observed = answer.answered ? answer.rcode : "no answer";
    if (answer.answered && answer.rcode == "NXDOMAIN") {
      // Confirmed over UDP; the policy answer must survive a transport change.
      const DnsAnswer over_tcp =
          probe_.query_a(options_.probe_host, options_.probe_port, options_.probe_blocked, true,
                         std::chrono::milliseconds(1000));
      observed += " over UDP, " + std::string(over_tcp.answered ? over_tcp.rcode : "no answer") +
                  " over TCP";
      return over_tcp.answered && over_tcp.rcode == "NXDOMAIN";
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  observed += " over UDP, expected NXDOMAIN";
  return false;
}

namespace {

// The two zone paths a config names.
struct ZonePaths {
  std::string exceptions;
  std::string blocks;
};

// One zone pair on its way into place: the zone names, the files and the
// policy behind them (null: the zones stay empty).
struct ZonePair {
  std::string prefix;  // "" for the resolver's own pair, "<label>." otherwise
  std::string exceptions_zone;
  std::string blocks_zone;
  std::string exceptions_path;
  std::string blocks_path;
  const Policy* policy = nullptr;
};

// One zone file on its way into place: the candidate, the target and what the
// target held before.
struct ZoneMove {
  fs::path candidate;
  fs::path target;
  ZoneBackup backup;
};

// Everything one activation touches.
struct Attempt {
  PeerLayout layout;
  std::string template_text;
  std::vector<ZonePair> pairs;
  std::vector<ZoneMove> moves;  // two per pair: exceptions, then blocks
  fs::path candidate_conf;
  std::string installed;  // the config to put in place, when |install_config|
  ZoneBackup config_backup;
  bool install_config = false;
};

void replace_all(std::string& text, const std::string& from, const std::string& to) {
  for (std::size_t at = text.find(from); at != std::string::npos;
       at = text.find(from, at + to.size())) {
    text.replace(at, from.size(), to);
  }
}

// Fills the template with |zone_values|, the options' values and the peer
// views (empty when the layout has none). An enrolled set fills the peer
// placeholders; without one they are emptied, so a config that held views
// loses them. The fragments are multi-line, which the template's guard
// against injected lines refuses, so they travel as tokens and are swapped
// in after the render.
bool render_resolver_config(const ActivatorOptions& options, const std::string& template_text,
                            const ZonePaths& zone_paths, const PeerLayout& layout,
                            const std::string& peer_candidate_dir, std::string& out,
                            std::string& error) {
  std::map<std::string, std::string> values = options.template_values;
  values[options.exceptions_zone_key] = zone_paths.exceptions;
  values[options.blocks_zone_key] = zone_paths.blocks;
  const std::string access_token = "gatekeeper-peer-access-token";
  const std::string views_token = "gatekeeper-peer-views-token";
  values[kAccessPlaceholder] = access_token;
  values[kViewsPlaceholder] = views_token;
  if (!render_template(template_text, values, out, error)) {
    return false;
  }
  replace_all(out, access_token, unbound_peer_access_fragment(layout));
  replace_all(out, views_token, unbound_peer_views_fragment(layout, peer_candidate_dir));
  error.clear();
  return true;
}

// The content of one candidate: the pair's policy under the pair's zone
// names, or SOA and NS only.
std::string zone_content(const ZonePair& pair, bool exceptions, std::uint32_t serial) {
  if (pair.policy == nullptr) {
    return empty_rpz_zone(exceptions ? pair.exceptions_zone : pair.blocks_zone, serial);
  }
  RpzOptions options;
  options.serial = serial;
  options.exceptions_zone = pair.exceptions_zone;
  options.blocks_zone = pair.blocks_zone;
  return rpz_zone(*pair.policy, exceptions ? RuleAction::kAllow : RuleAction::kBlock, options);
}

// The template text; empty and |detail| filled when it cannot be read, or
// when peers are enrolled and it lacks a peer placeholder.
std::string read_template(const ActivatorOptions& options, const PeerLayout& layout,
                          std::string& detail) {
  std::ifstream in(options.conf_template_path, std::ios::binary);
  if (!in) {
    detail = "cannot read the resolver config template: " + options.conf_template_path;
    return "";
  }
  std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  if (layout.peers.empty()) {
    return text;
  }
  const std::vector<std::string> missing = missing_peer_placeholders(text);
  if (missing.empty()) {
    return text;
  }
  detail = "cannot render the candidate config: the template has no placeholder " +
           missing.front() + " for the peer views";
  return "";
}

// The pairs of one activation: the resolver's own, every peer's, then the
// default view's. A view reads the resolver's own rpz sections on top of its
// own (observed on Unbound 1.22.0), so while peers are enrolled the resolver's
// pair stays empty: each view carries a whole policy and nothing else does.
std::vector<ZonePair> zone_pairs(const ActivatorOptions& options, const Policy& policy,
                                 const std::vector<PeerPolicy>& peers, const PeerLayout& layout) {
  const RpzOptions rpz;
  std::vector<ZonePair> pairs;
  pairs.push_back({
      "",
      rpz.exceptions_zone,
      rpz.blocks_zone,
      options.exceptions_zone,
      options.blocks_zone,
      layout.peers.empty() ? &policy : nullptr,
  });
  for (std::size_t i = 0; i < layout.peers.size(); ++i) {
    const PeerZonePair& peer = layout.peers[i];
    pairs.push_back({
        peer.label + ".",
        peer.exceptions_zone,
        peer.blocks_zone,
        peer.exceptions_path,
        peer.blocks_path,
        peers[i].policy.get(),
    });
  }
  if (!layout.peers.empty()) {
    const PeerZonePair& fallback = layout.fallback;
    pairs.push_back({
        fallback.label + ".",
        fallback.exceptions_zone,
        fallback.blocks_zone,
        fallback.exceptions_path,
        fallback.blocks_path,
        nullptr,
    });
  }
  return pairs;
}

// Writes every candidate zone file. The candidates go first: nothing active
// changes while they are written.
bool write_candidates(const ActivatorOptions& options, Attempt& attempt, std::uint32_t serial,
                      std::string& detail) {
  const fs::path candidate_dir(options.candidate_dir);
  attempt.candidate_conf = candidate_dir / "candidate.conf";
  for (const ZonePair& pair : attempt.pairs) {
    for (const bool exceptions : {true, false}) {
      const char* kind = exceptions ? "exceptions" : "blocks";
      const fs::path target(exceptions ? pair.exceptions_path : pair.blocks_path);
      ZoneMove move{candidate_dir / (pair.prefix + kind + ".rpz.candidate"), target, {}};
      std::error_code ec;
      write_file_atomic(move.candidate, zone_content(pair, exceptions, serial), ec);
      attempt.moves.push_back(move);
      if (ec) {
        detail = "cannot write a zone candidate (" + move.candidate.string() + "): " + ec.message();
        return false;
      }
    }
  }
  return true;
}

void remove_candidates(const Attempt& attempt) {
  std::error_code ec;
  fs::remove(attempt.candidate_conf, ec);
  for (const ZoneMove& move : attempt.moves) {
    fs::remove(move.candidate, ec);
  }
}

// Puts the first |count| targets back to what they held before the activation.
void restore_targets(const std::vector<ZoneMove>& moves, std::size_t count) {
  for (std::size_t i = 0; i < count && i < moves.size(); ++i) {
    std::error_code ec;
    if (moves[i].backup.existed) {
      write_file_atomic(moves[i].target, moves[i].backup.content, ec);
    } else {
      fs::remove(moves[i].target, ec);
    }
  }
}

// Renders the candidate config, has the validator judge it, and renders the
// config to install. False and |detail| filled when the validator or the
// template refused; the candidates are removed then. Both the exit status and
// the printed reports count (ADR 0002). Views go into the config in place
// when peers are enrolled, and come out of it when the last one leaves.
bool validate_candidate(const ActivatorOptions& options, Commander& commander, Attempt& attempt,
                        std::string& detail) {
  std::error_code ec;
  attempt.config_backup = read_backup(options.resolver_conf);
  const bool views_in_place = attempt.config_backup.existed &&
                              attempt.config_backup.content.find(kViewsMarker) != std::string::npos;
  attempt.install_config = !attempt.layout.peers.empty() || views_in_place;

  std::string candidate_config;
  const ZonePaths candidate_paths{
      attempt.moves[0].candidate.string(),
      attempt.moves[1].candidate.string(),
  };
  if (!render_resolver_config(options, attempt.template_text, candidate_paths, attempt.layout,
                              options.candidate_dir, candidate_config, detail)) {
    detail = "cannot render the candidate config: " + detail;
    remove_candidates(attempt);
    return false;
  }
  write_file_atomic(attempt.candidate_conf, candidate_config, ec);
  const CommandResult checked =
      commander.run(std::vector<std::string>{options.checkconf, attempt.candidate_conf.string()},
                    options.command_timeout);
  fs::remove(attempt.candidate_conf, ec);  // The validator served its purpose.
  if (!checkconf_accepted(checked.exit_code, checked.output)) {
    detail = "unbound-checkconf rejected the candidate: " + tidy(checked.output);
    remove_candidates(attempt);
    return false;
  }
  if (attempt.install_config &&
      !render_resolver_config(options, attempt.template_text,
                              ZonePaths{
                                  options.exceptions_zone,
                                  options.blocks_zone,
                              },
                              attempt.layout, "", attempt.installed, detail)) {
    detail = "cannot render the resolver config: " + detail;
    remove_candidates(attempt);
    return false;
  }
  for (ZoneMove& move : attempt.moves) {
    move.backup = read_backup(move.target);
  }
  return true;
}

// Ends a failed activation after |moved| renames: the files and, when
// |with_config| says so, the config go back, and the resolver reads them
// again. Nothing moves before the first rename, so that failure is dry.
ActivationOutcome undo(const ActivatorOptions& options, Commander& commander, Attempt& attempt,
                       std::size_t moved, bool with_config, ActivationStep step,
                       const std::string& what) {
  std::error_code ec;
  restore_targets(attempt.moves, moved);
  if (with_config) {
    if (attempt.config_backup.existed) {
      write_file_atomic(options.resolver_conf, attempt.config_backup.content, ec);
    } else {
      fs::remove(options.resolver_conf, ec);
    }
  }
  std::string detail = what;
  if (moved > 0 || with_config) {
    detail += "; rolled back to the previous policy";
    const CommandResult reload = commander.run(
        std::vector<std::string>{options.control, "-c", options.resolver_conf, "reload"},
        options.command_timeout);
    if (reload.exit_code != 0) {
      detail += " (the rollback reload also failed: " + tidy(reload.output) + ")";
    }
  }
  remove_candidates(attempt);
  return ActivationOutcome{false, step, detail};
}

}  // namespace

ActivationOutcome ResolverActivator::activate(const Policy& policy,
                                              const std::vector<PeerPolicy>& peers,
                                              std::uint32_t serial) const {
  ActivationOutcome outcome;
  std::error_code ec;
  fs::create_directories(options_.candidate_dir, ec);

  // Candidates first: nothing active changes while they are written and
  // validated.
  Attempt attempt;
  std::string layout_error;
  attempt.layout = peer_layout(peers, options_, layout_error);
  outcome.failed_at = ActivationStep::kValidate;
  if (!layout_error.empty()) {
    outcome.detail = "cannot lay out the peer views: " + layout_error;
    return outcome;
  }
  attempt.template_text = read_template(options_, attempt.layout, outcome.detail);
  if (attempt.template_text.empty()) {
    return outcome;
  }
  attempt.pairs = zone_pairs(options_, policy, peers, attempt.layout);
  if (!write_candidates(options_, attempt, serial, outcome.detail)) {
    remove_candidates(attempt);
    return outcome;
  }
  if (!validate_candidate(options_, commander_, attempt, outcome.detail)) {
    return outcome;
  }

  // Every candidate the validator saw moves into place, then the resolver
  // reads the new set.
  std::size_t moved = 0;
  for (; moved < attempt.moves.size(); ++moved) {
    ZoneMove& move = attempt.moves[moved];
    fs::rename(move.candidate, move.target, ec);
    if (ec) {
      const std::string what =
          "cannot move a zone file into place (" + move.target.string() + "): " + ec.message();
      return undo(options_, commander_, attempt, moved, false, ActivationStep::kRename, what);
    }
  }
  if (attempt.install_config) {
    write_file_atomic(options_.resolver_conf, attempt.installed, ec);
    if (ec) {
      const std::string what = "cannot install the resolver config: " + ec.message();
      return undo(options_, commander_, attempt, moved, false, ActivationStep::kRename, what);
    }
  }

  const CommandResult reload = control_command({"reload"});
  if (reload.exit_code != 0) {
    const std::string what = "unbound-control reload failed: " + tidy(reload.output);
    return undo(options_, commander_, attempt, moved, attempt.install_config,
                ActivationStep::kReload, what);
  }
  if (!wait_for_control()) {
    const std::string what = "the control channel stopped answering after the reload";
    return undo(options_, commander_, attempt, moved, attempt.install_config,
                ActivationStep::kConfirm, what);
  }

  const bool with_views = !attempt.layout.peers.empty();
  outcome.accepted = true;
  remove_candidates(attempt);
  if (with_views || options_.probe_host.empty() || options_.probe_blocked.empty()) {
    // The behaviour probe has no source address inside the tunnel, so with
    // views the confirmation is the control channel alone.
    outcome.detail = "serial " + std::to_string(serial) +
                     " active; confirmed on the control channel, without a behaviour probe";
    if (with_views) {
      outcome.detail += "; " + std::to_string(attempt.layout.peers.size()) +
                        " peer view(s) and the empty default view are in the resolver config";
    }
    return outcome;
  }

  std::string observed;
  if (probe_confirms_block(observed)) {
    outcome.detail = "serial " + std::to_string(serial) + " active; " + options_.probe_blocked +
                     " answers NXDOMAIN over UDP and TCP";
    return outcome;
  }
  const std::string what =
      "the policy is not in force: " + options_.probe_blocked + " answered " + observed;
  return undo(options_, commander_, attempt, moved, attempt.install_config,
              ActivationStep::kConfirm, what);
}

ActivationOutcome ResolverActivator::activate(const Policy& policy, std::uint32_t serial) const {
  return activate(policy, {}, serial);
}

}  // namespace gatekeeper
