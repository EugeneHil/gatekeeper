#ifndef GATEKEEPER_PEER_SOURCE_HPP
#define GATEKEEPER_PEER_SOURCE_HPP

#include <memory>
#include <string>
#include <vector>

#include "policy.hpp"
#include "resolver_activation.hpp"

namespace gatekeeper {

// One entry of the peers source: the tunnel address and either the policy
// document the peer runs (|policy_json|, parsed into |policy|) or the
// resolver's own active policy (|policy_json| empty, |policy| null here and
// filled in by the service).
struct PeerSpec {
  std::string address;
  std::string policy_json;
  std::shared_ptr<const Policy> policy;
};

// The peers source: a JSON array of {"address": "10.0.0.2", "policy": ...}
// objects, where policy is a policy document or the string "active". False
// and |error| filled when the document is not an array, an entry lacks an
// address or a policy, or a policy does not parse; |specs| is empty then.
bool parse_peers_source(const std::string& json, std::vector<PeerSpec>& specs, std::string& error);

}  // namespace gatekeeper

#endif
