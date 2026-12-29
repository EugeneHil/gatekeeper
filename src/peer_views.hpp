#ifndef GATEKEEPER_PEER_VIEWS_HPP
#define GATEKEEPER_PEER_VIEWS_HPP

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "policy.hpp"
#include "resolver_activation.hpp"

namespace gatekeeper {

// The comment both fragments carry, so a later activation can tell a resolver
// config that still holds peer zones.
inline constexpr const char* kViewsMarker = "# gatekeeper:views-begin";
inline constexpr const char* kAccessPlaceholder = "peer_access";  // in the server section
inline constexpr const char* kViewsPlaceholder = "peer_views";    // after the server section

// The DNS label of an IPv4 address: 10.0.0.2 becomes 10-0-0-2. False for
// anything that is not an IPv4 literal (a name, a range, an IPv6 address).
bool peer_label(const std::string& address, std::string& label, std::string& error);

// The zone pairs of |peers|, in the directory of the resolver's own zone
// files. False and |error| filled when an address is not an IPv4 literal or
// appears twice.
PeerLayout peer_layout(const std::vector<PeerPolicy>& peers, const ActivatorOptions& options,
                       std::string& error);

// A zone file with no trigger record: SOA and NS only.
std::string empty_rpz_zone(const std::string& zone, std::uint32_t serial);

// The access-control-tag lines for the server section, and the tagged RPZ sections
// that follow it. Both are empty when no peer is enrolled. With a
// |candidate_dir| the zones read the candidate files there; without one, the
// files in place.
std::string unbound_peer_access_fragment(const PeerLayout& layout);
std::string unbound_peer_views_fragment(const PeerLayout& layout, const std::string& candidate_dir);

// The template placeholder names |text| lacks, in the order the config needs
// them: the access lines, then the tagged zones.
std::vector<std::string> missing_peer_placeholders(const std::string& template_text);

}  // namespace gatekeeper

#endif
