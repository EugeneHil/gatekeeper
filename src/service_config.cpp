#include "service_config.hpp"

#include <nlohmann/json.hpp>

#include "resolver_config.hpp"

namespace gatekeeper {
namespace {

bool optional_int(const nlohmann::json& document, const char* key, int fallback, int& into,
                  std::string& error) {
  const auto found = document.find(key);
  if (found == document.end() || found->is_null()) {
    into = fallback;
    return true;
  }
  if (!found->is_number_integer()) {
    error = std::string("\"") + key + "\" must be an integer";
    return false;
  }
  into = found->get<int>();
  return true;
}

}  // namespace

namespace {

// The optional "panel" section (ADR 0007): bind, port, state directory; the
// service's database, policy source and audit trail are shared with it.
bool parse_panel(const nlohmann::json& document, ServiceConfig& config, std::string& error) {
  const auto panel = document.find("panel");
  if (panel == document.end() || panel->is_null()) {
    return true;  // the panel is off without a section
  }
  if (!panel->is_object()) {
    error = R"("panel" must be an object when present)";
    return false;
  }
  const auto bind = panel->find("bind");
  if (bind == panel->end() || !bind->is_string() || bind->get<std::string>().empty()) {
    error = R"(the panel section needs a non-empty string "bind")";
    return false;
  }
  config.panel.bind_address = bind->get<std::string>();
  if (!optional_int(*panel, "port", 9445, config.panel.port, error)) {
    return false;
  }
  if (config.panel.port <= 0 || config.panel.port > 65535) {
    error = R"("panel"."port" must be a TCP port)";
    return false;
  }
  const auto state = panel->find("stateDir");
  if (state == panel->end() || !state->is_string() || state->get<std::string>().empty()) {
    error = R"(the panel section needs a non-empty string "stateDir")";
    return false;
  }
  config.panel.state_dir = state->get<std::string>();
  config.panel.database_path = config.database_path;
  config.panel.policy_source_path = config.policy_source_path;
  // The panel edits the peers source the operator configured; without one
  // the panel carries no peers routes at all.
  config.panel.peers_source_path = config.peers_source_path;
  config.panel.audit_path = config.audit_path;
  return true;
}

}  // namespace

std::shared_ptr<ServiceConfig> ServiceConfig::from_json(const std::string& json,
                                                        std::string& error) {
  nlohmann::json document;
  try {
    document = nlohmann::json::parse(json);
  } catch (const nlohmann::json::exception& exc) {
    error = std::string("malformed service config: ") + exc.what();
    return nullptr;
  }
  if (!document.is_object()) {
    error = "the service config must be an object";
    return nullptr;
  }
  auto config = std::make_shared<ServiceConfig>();
  const auto database = document.find("databasePath");
  if (database == document.end() || !database->is_string() ||
      database->get<std::string>().empty()) {
    error = R"(the service config needs a non-empty string "databasePath")";
    return nullptr;
  }
  config->database_path = database->get<std::string>();
  const auto source = document.find("policySourcePath");
  if (source == document.end() || !source->is_string() || source->get<std::string>().empty()) {
    error = R"(the service config needs a non-empty string "policySourcePath")";
    return nullptr;
  }
  config->policy_source_path = source->get<std::string>();
  const auto peers = document.find("peersSourcePath");
  if (peers != document.end() && !peers->is_null()) {
    if (!peers->is_string() || peers->get<std::string>().empty()) {
      error = R"("peersSourcePath" must be a non-empty string when present)";
      return nullptr;
    }
    config->peers_source_path = peers->get<std::string>();
  }
  const auto audit = document.find("auditPath");
  if (audit != document.end() && !audit->is_null()) {
    if (!audit->is_string() || audit->get<std::string>().empty()) {
      error = R"("auditPath" must be a non-empty string when present)";
      return nullptr;
    }
    config->audit_path = audit->get<std::string>();
  }
  if (!optional_int(document, "pollSeconds", 5, config->poll_seconds, error) ||
      !optional_int(document, "counterRetentionDays", 30, config->counter_retention_days, error)) {
    return nullptr;
  }
  if (config->poll_seconds <= 0) {
    error = R"("pollSeconds" must be positive)";
    return nullptr;
  }
  if (!parse_panel(document, *config, error)) {
    return nullptr;
  }
  const auto resolver = document.find("resolver");
  if (resolver == document.end() || !resolver->is_object()) {
    error = R"(the service config needs a "resolver" object)";
    return nullptr;
  }
  const auto resolver_config = ResolverConfig::from_json(resolver->dump(), error);
  if (resolver_config == nullptr) {
    return nullptr;
  }
  config->resolver = resolver_config->options;
  error.clear();
  return config;
}

}  // namespace gatekeeper
