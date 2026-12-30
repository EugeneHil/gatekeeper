#ifndef GATEKEEPER_SERVICE_CONFIG_HPP
#define GATEKEEPER_SERVICE_CONFIG_HPP

#include <memory>
#include <string>

#include "panel_server.hpp"
#include "resolver_activation.hpp"
#include "server.hpp"

namespace gatekeeper {

// The service configuration file: where the state lives, how often to poll,
// and how to drive the resolver (same shape as the resolver config).
class ServiceConfig {
 public:
  std::string database_path;
  std::string policy_source_path;
  std::string peers_source_path;  // empty: no per-peer policies are read
  std::string audit_path;
  int poll_seconds = 5;
  int counter_retention_days = 30;
  ActivatorOptions resolver;
  // The web panel (ADR 0007). An empty bind_address keeps the panel off;
  // the section shares the service's database, policy source and audit
  // trail, so only the bind, the port and the state directory are here.
  PanelOptions panel;

  // Null and |error| filled when the document is malformed or incomplete.
  static std::shared_ptr<ServiceConfig> from_json(const std::string& json, std::string& error);
};

}  // namespace gatekeeper

#endif
