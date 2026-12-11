#ifndef GATEKEEPER_RPZ_RENDER_HPP
#define GATEKEEPER_RPZ_RENDER_HPP

#include <cstdint>
#include <string>

#include "policy.hpp"

namespace gatekeeper {

// Renders a policy into Response Policy Zone files for Unbound, following the
// Proposed decision in docs/adr/0002-resolver-selection.md. Zone names, $ORIGIN
// and SOA handling are on the ADR 0002 lab verification list: the format here is
// the documented sketch, not a verified Unbound input yet.
struct RpzOptions {
  std::string origin = "rpz.gatekeeper.invalid.";
  std::uint32_t serial = 1;
  std::uint32_t ttl = 60;
};

struct RpzFiles {
  std::string exceptions;  // allow rules -> rpz-passthru records
  std::string blocks;      // block rules -> nxdomain records
};

// The records of one action, sorted by domain, one line each and newline
// terminated. Empty when the policy has no rule of that action.
std::string rpz_zone_body(const Policy& policy, RuleAction action, std::uint32_t ttl = 60);

// A complete zone file: $ORIGIN, $TTL, an SOA record and the zone body.
std::string rpz_zone(const Policy& policy, RuleAction action, const RpzOptions& options);

// Writes both zone files through write_file_atomic. When the second write
// fails, the first file is restored to its previous content (or removed when
// there was none) and false is returned with |error| set.
bool write_rpz_files(const Policy& policy, const RpzFiles& files, const RpzOptions& options,
                     std::string& error);

// An unbound.conf fragment loading both zones. The exceptions section comes
// first: Unbound applies rpz sections in order and a PASSTHRU match ends the
// lookup, so an exception must be able to win over a block (ADR 0002).
std::string unbound_rpz_conf_fragment(const RpzFiles& files, const std::string& origin);

}  // namespace gatekeeper

#endif
