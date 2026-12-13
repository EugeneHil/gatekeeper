#ifndef GATEKEEPER_RESOLVER_CONFIG_HPP
#define GATEKEEPER_RESOLVER_CONFIG_HPP

#include <memory>
#include <string>

#include "resolver_activation.hpp"

namespace gatekeeper {

// The resolver section of the service configuration, parsed from JSON. The
// shape matches config.example.json; every path and program is required, the
// probe is optional (a host without port or blocked name is an error).
class ResolverConfig {
 public:
  ActivatorOptions options;

  // Null and |error| filled when the document is malformed or incomplete.
  static std::shared_ptr<ResolverConfig> from_json(const std::string& json, std::string& error);
};

}  // namespace gatekeeper

#endif
