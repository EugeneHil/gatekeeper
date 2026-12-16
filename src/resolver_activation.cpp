#include "resolver_activation.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <regex>
#include <thread>
#include <utility>

#include "conf_template.hpp"
#include "fs_util.hpp"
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

void ResolverActivator::rollback(const ZoneBackup& exceptions, const ZoneBackup& blocks,
                                 std::string& detail) const {
  std::error_code ec;
  if (exceptions.existed) {
    write_file_atomic(options_.exceptions_zone, exceptions.content, ec);
  } else {
    fs::remove(options_.exceptions_zone, ec);
  }
  ec.clear();
  if (blocks.existed) {
    write_file_atomic(options_.blocks_zone, blocks.content, ec);
  } else {
    fs::remove(options_.blocks_zone, ec);
  }
  const CommandResult reload = control_command({"reload"});
  detail += "; rolled back to the previous policy";
  if (reload.exit_code != 0) {
    detail += " (the rollback reload also failed: " + tidy(reload.output) + ")";
  }
}

ActivationOutcome ResolverActivator::activate(const Policy& policy, std::uint32_t serial) const {
  ActivationOutcome outcome;
  std::error_code ec;
  fs::create_directories(options_.candidate_dir, ec);

  // Candidates first: nothing active changes while they are written.
  RpzOptions rpz;
  rpz.serial = serial;
  const fs::path exceptions_candidate =
      fs::path(options_.candidate_dir) / "exceptions.rpz.candidate";
  const fs::path blocks_candidate = fs::path(options_.candidate_dir) / "blocks.rpz.candidate";
  write_file_atomic(exceptions_candidate, rpz_zone(policy, RuleAction::kAllow, rpz), ec);
  if (ec) {
    outcome.failed_at = ActivationStep::kValidate;
    outcome.detail = "cannot write the exceptions candidate: " + ec.message();
    return outcome;
  }
  write_file_atomic(blocks_candidate, rpz_zone(policy, RuleAction::kBlock, rpz), ec);
  if (ec) {
    outcome.failed_at = ActivationStep::kValidate;
    outcome.detail = "cannot write the blocks candidate: " + ec.message();
    return outcome;
  }

  // The candidate config points at the candidate files, and the validator
  // decides. Both the exit status and the printed reports count (ADR 0002).
  std::map<std::string, std::string> values = options_.template_values;
  values[options_.exceptions_zone_key] = exceptions_candidate.string();
  values[options_.blocks_zone_key] = blocks_candidate.string();
  std::string rendered;
  std::string template_error;
  {
    std::ifstream in(options_.conf_template_path, std::ios::binary);
    if (!in) {
      outcome.failed_at = ActivationStep::kValidate;
      outcome.detail = "cannot read the resolver config template: " + options_.conf_template_path;
      return outcome;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (!render_template(text, values, rendered, template_error)) {
      outcome.failed_at = ActivationStep::kValidate;
      outcome.detail = "cannot render the candidate config: " + template_error;
      return outcome;
    }
  }
  const fs::path candidate_conf = fs::path(options_.candidate_dir) / "candidate.conf";
  write_file_atomic(candidate_conf, rendered, ec);

  const CommandResult checked =
      commander_.run(std::vector<std::string>{options_.checkconf, candidate_conf.string()},
                     options_.command_timeout);
  const std::string validator_detail = tidy(checked.output);
  if (!checkconf_accepted(checked.exit_code, checked.output)) {
    outcome.failed_at = ActivationStep::kValidate;
    outcome.detail = "unbound-checkconf rejected the candidate: " + validator_detail;
    fs::remove(candidate_conf, ec);
    fs::remove(exceptions_candidate, ec);
    fs::remove(blocks_candidate, ec);
    return outcome;
  }

  fs::remove(candidate_conf, ec);  // The validator served its purpose; the files move next.
  const ZoneBackup exceptions_backup = read_backup(options_.exceptions_zone);
  const ZoneBackup blocks_backup = read_backup(options_.blocks_zone);

  fs::rename(exceptions_candidate, options_.exceptions_zone, ec);
  if (ec) {
    outcome.failed_at = ActivationStep::kRename;
    outcome.detail = "cannot move the exceptions zone into place: " + ec.message();
    return outcome;
  }
  fs::rename(blocks_candidate, options_.blocks_zone, ec);
  if (ec) {
    outcome.failed_at = ActivationStep::kRename;
    outcome.detail = "cannot move the blocks zone into place: " + ec.message();
    rollback(exceptions_backup, blocks_backup, outcome.detail);
    return outcome;
  }

  const CommandResult reload = control_command({"reload"});
  if (reload.exit_code != 0) {
    outcome.failed_at = ActivationStep::kReload;
    outcome.detail = "unbound-control reload failed: " + tidy(reload.output);
    rollback(exceptions_backup, blocks_backup, outcome.detail);
    return outcome;
  }

  if (!wait_for_control()) {
    outcome.failed_at = ActivationStep::kConfirm;
    outcome.detail = "the control channel stopped answering after the reload";
    rollback(exceptions_backup, blocks_backup, outcome.detail);
    return outcome;
  }

  if (options_.probe_host.empty() || options_.probe_blocked.empty()) {
    outcome.accepted = true;
    outcome.detail = "serial " + std::to_string(serial) +
                     " active; confirmed on the control channel, without a behaviour probe";
    return outcome;
  }

  std::string observed;
  if (probe_confirms_block(observed)) {
    outcome.accepted = true;
    outcome.detail = "serial " + std::to_string(serial) + " active; " + options_.probe_blocked +
                     " answers NXDOMAIN over UDP and TCP";
    return outcome;
  }
  outcome.failed_at = ActivationStep::kConfirm;
  outcome.detail =
      "the policy is not in force: " + options_.probe_blocked + " answered " + observed;
  rollback(exceptions_backup, blocks_backup, outcome.detail);
  return outcome;
}

}  // namespace gatekeeper
