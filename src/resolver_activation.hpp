#ifndef GATEKEEPER_RESOLVER_ACTIVATION_HPP
#define GATEKEEPER_RESOLVER_ACTIVATION_HPP

#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "dns_probe.hpp"
#include "policy.hpp"
#include "process.hpp"

namespace gatekeeper {

// Whether unbound-checkconf accepted a config: exit 0, and no error or warning
// in what it printed. Unbound 1.26.3 on Windows exits 0 on a malformed and on a
// missing policy file and reports them on standard error (ADR 0002), so the
// exit status alone proves nothing.
bool checkconf_accepted(int exit_code, const std::string& output);

// Where an activation stopped. The steps run in the order of ADR 0002:
// validate the candidate, rename it into place, reload, confirm in force.
enum class ActivationStep : std::uint8_t {
  kStart,  // the resolver had to be brought back first
  kValidate,
  kRename,
  kReload,
  kConfirm,
};

// What was on disk before an activation touched it, for the rollback.
struct ZoneBackup {
  std::string content;
  bool existed = false;
};

// Per-peer policies (ADR 0007, point 5). The resolver is the enforcement
// point: Unbound picks a view by the client's address, and every view reads
// its own RPZ pair. A view does not read the resolver's own rpz sections, so
// an address that belongs to no enrolled peer falls to a default view with
// empty zones and resolves freely - the pilot's fail-open rule.

// The policy one enrolled peer runs.
struct PeerPolicy {
  std::string address;
  std::shared_ptr<const Policy> policy;
};

// The zone pair of one view: the DNS label derived from the address, the view
// it belongs to, the zone names and the files that hold them.
struct PeerZonePair {
  std::string address;  // the dotted IPv4 address, as access-control-view takes it
  std::string label;
  std::string view;
  std::string exceptions_zone;
  std::string blocks_zone;
  std::string exceptions_path;
  std::string blocks_path;
};

// Every view of one activation: one pair per peer, then the fallback view
// that covers every other address. |peers| is empty when none is enrolled.
struct PeerLayout {
  std::vector<PeerZonePair> peers;
  PeerZonePair fallback;
};

struct ActivationOutcome {
  bool accepted = false;
  ActivationStep failed_at = ActivationStep::kValidate;
  std::string detail;  // what happened, for the log and the panel
};

// Everything an activation touches. Paths come from the service configuration;
// see config.example.json.
struct ActivatorOptions {
  std::string unbound;             // the resolver program, for starts and restarts
  std::string checkconf;           // unbound-checkconf program
  std::string control;             // unbound-control program
  std::string resolver_conf;       // the config the running daemon reads (-c)
  std::string conf_template_path;  // rendered into the candidate config for validation
  std::map<std::string, std::string> template_values;  // every placeholder but the zone paths
  std::string exceptions_zone_key = "exceptions_zone";
  std::string blocks_zone_key = "blocks_zone";
  std::string exceptions_zone;  // active zone files
  std::string blocks_zone;
  std::string candidate_dir;  // candidate files are written here first
  std::chrono::milliseconds command_timeout{60000};
  std::chrono::milliseconds confirm_timeout{8000};
  std::string probe_host;  // empty disables the behaviour probe
  std::uint16_t probe_port = 0;
  std::string probe_blocked;  // a name this policy must answer NXDOMAIN for
};

// Activates one policy on the resolver, with the sequence ADR 0002 requires:
// validate the candidate files with unbound-checkconf, rename them into place,
// reload, confirm that the daemon answers and that the policy is in force.
// Any failure restores the previous zone files and reloads them, so the last
// known-good policy stays active.
class ResolverActivator {
 public:
  ResolverActivator(ActivatorOptions options, Commander& commander, ResolverProbe& probe);

  [[nodiscard]] ActivationOutcome activate(const Policy& policy, std::uint32_t serial) const;

  // The same sequence for the resolver's own policy and the policy of every
  // enrolled peer (ADR 0007, point 5). The candidate config carries one view
  // per peer and the empty default view, and the validator sees all of it;
  // once accepted, the resolver config in place is replaced by the one that
  // names the files in place, so the running resolver holds the views after
  // the reload. Without peers the resolver config is left alone, unless it
  // still holds views from an earlier activation. The behaviour probe has no
  // source address inside the tunnel, so with views the confirmation is the
  // control channel alone.
  [[nodiscard]] ActivationOutcome activate(const Policy& policy,
                                           const std::vector<PeerPolicy>& peers,
                                           std::uint32_t serial) const;

 private:
  [[nodiscard]] bool wait_for_control() const;
  [[nodiscard]] CommandResult control_command(const std::vector<std::string>& arguments) const;
  // True once a probe over UDP answers NXDOMAIN, then confirmed over TCP.
  [[nodiscard]] bool probe_confirms_block(std::string& observed) const;

  ActivatorOptions options_;
  Commander& commander_;
  ResolverProbe& probe_;
};

}  // namespace gatekeeper

#endif
