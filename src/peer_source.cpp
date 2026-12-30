#include "peer_source.hpp"

#include <nlohmann/json.hpp>

namespace gatekeeper {

bool parse_peers_source(const std::string& json, std::vector<PeerSpec>& specs, std::string& error) {
  specs.clear();
  nlohmann::json document;
  try {
    document = nlohmann::json::parse(json);
  } catch (const nlohmann::json::exception& exc) {
    error = std::string("malformed peers source: ") + exc.what();
    return false;
  }
  if (!document.is_array()) {
    error = "the peers source must be an array of {address, policy} objects";
    return false;
  }
  for (const auto& entry : document) {
    if (!entry.is_object()) {
      error = "every peers source entry must be an object with an address and a policy";
      return false;
    }
    const auto address = entry.find("address");
    if (address == entry.end() || !address->is_string() || address->get<std::string>().empty()) {
      error = R"(every peers source entry needs a non-empty string "address")";
      return false;
    }
    const auto policy = entry.find("policy");
    if (policy == entry.end() || policy->is_null()) {
      error = "the peer " + address->get<std::string>() + " has no \"policy\"";
      return false;
    }
    PeerSpec spec;
    spec.address = address->get<std::string>();
    if (policy->is_string()) {
      if (policy->get<std::string>() != "active") {
        error = "the policy of peer " + spec.address + " must be a policy document or \"active\"";
        return false;
      }
    } else if (policy->is_object()) {
      spec.policy_json = policy->dump();
      spec.policy = Policy::from_json(spec.policy_json, error);
      if (spec.policy == nullptr) {
        std::string invalid = "the policy of peer ";
        invalid += spec.address;
        invalid += " is invalid (" + error + ")";
        error = invalid;
        return false;
      }
    } else {
      error = "the policy of peer " + spec.address + " must be a policy document or \"active\"";
      return false;
    }
    specs.push_back(std::move(spec));
  }
  error.clear();
  return true;
}

}  // namespace gatekeeper
