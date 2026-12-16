#ifndef GATEKEEPER_RPZ_RENDER_HPP
#define GATEKEEPER_RPZ_RENDER_HPP

#include <cstdint>
#include <string>

#include "policy.hpp"

namespace gatekeeper {

// Renders a policy into Response Policy Zone files for Unbound, in the record
// format the DNS lab observed on Unbound 1.22.0, 1.24.2 and 1.26.3 (see
// docs/adr/0002-resolver-selection.md). Running the rendered files through the
// lab fixture itself is still open.
struct RpzOptions {
  std::string exceptions_zone = "exceptions.rpz.gatekeeper.test.";
  std::string blocks_zone = "blocks.rpz.gatekeeper.test.";
  std::uint32_t serial = 1;
  std::uint32_t ttl = 300;  // trigger records; the SOA and NS use the lab's 3600
};

struct RpzFiles {
  std::string exceptions;  // allow rules -> rpz-passthru records
  std::string blocks;      // block rules -> nxdomain records
};

// The trigger records of one action, sorted by domain. Every rule gives a bare
// trigger for its own name and a wildcard trigger for its children, both with
// the zone name as part of the owner name, because Unbound refuses a trigger
// outside its zone. Empty when the policy has no rule of that action.
std::string rpz_zone_body(const Policy& policy, RuleAction action, const std::string& zone,
                          std::uint32_t ttl = 300);

// A complete zone file: SOA, NS and the trigger records of that action.
std::string rpz_zone(const Policy& policy, RuleAction action, const RpzOptions& options);

// Writes both zone files through write_file_atomic. When the second write
// fails, the first file is restored to its previous content (or removed when
// there was none) and false is returned with |error| set.
bool write_rpz_files(const Policy& policy, const RpzFiles& files, const RpzOptions& options,
                     std::string& error);

// Two rpz sections for the server section of unbound.conf, tab indented as that
// file requires. The exceptions section comes first: Unbound reads rpz sections
// in order and the first match decides, so an exception wins over a block.
// Validating the candidate files and reloading the resolver are separate steps
// described in ADR 0002.
std::string unbound_rpz_conf_fragment(const RpzFiles& files, const RpzOptions& options);

}  // namespace gatekeeper

#endif
