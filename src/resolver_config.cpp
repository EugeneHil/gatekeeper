#include "resolver_config.hpp"

#include <nlohmann/json.hpp>
#include <utility>
#include <vector>

namespace gatekeeper {
namespace {

// The string value of |key|, or an empty string with |present| false when the
// key is missing, not a string, or empty.
std::string required_string(const nlohmann::json& document, const char* key, bool& present) {
  const auto found = document.find(key);
  if (found == document.end() || !found->is_string() || found->get<std::string>().empty()) {
    present = false;
    return "";
  }
  present = true;
  return found->get<std::string>();
}

bool read_required_strings(const nlohmann::json& document,
                           const std::vector<std::pair<const char*, std::string*>>& required,
                           std::string& error) {
  for (const auto& [key, into] : required) {
    bool present = false;
    *into = required_string(document, key, present);
    if (!present) {
      error = std::string("resolver config needs a non-empty string \"") + key + "\"";
      return false;
    }
  }
  return true;
}

bool read_optional_int(const nlohmann::json& document, const char* key, int fallback, int& into,
                       std::string& error) {
  const auto found = document.find(key);
  if (found == document.end()) {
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

bool read_probe(const nlohmann::json& document, ActivatorOptions& options, std::string& error) {
  const auto probe = document.find("probe");
  if (probe == document.end() || probe->is_null()) {
    return true;  // The behaviour probe stays off.
  }
  if (!probe->is_object()) {
    error = "\"probe\" must be an object";
    return false;
  }
  bool host_present = false;
  bool name_present = false;
  options.probe_host = required_string(*probe, "host", host_present);
  options.probe_blocked = required_string(*probe, "blockedName", name_present);
  if (!host_present || !name_present) {
    error = R"(the probe needs a string "host" and a string "blockedName")";
    return false;
  }
  const auto port = probe->find("port");
  if (port == probe->end() || !port->is_number_integer()) {
    error = R"(the probe needs an integer "port")";
    return false;
  }
  const long value = port->get<long>();
  if (value <= 0 || value > 65535) {
    error = "the probe port must be between 1 and 65535";
    return false;
  }
  options.probe_port = static_cast<std::uint16_t>(value);
  return true;
}

}  // namespace

std::shared_ptr<ResolverConfig> ResolverConfig::from_json(const std::string& json,
                                                          std::string& error) {
  nlohmann::json document;
  try {
    document = nlohmann::json::parse(json);
  } catch (const nlohmann::json::exception& exc) {
    error = std::string("malformed resolver config: ") + exc.what();
    return nullptr;
  }
  if (!document.is_object()) {
    error = "the resolver config must be an object";
    return nullptr;
  }
  auto config = std::make_shared<ResolverConfig>();
  ActivatorOptions& options = config->options;
  if (!read_required_strings(document,
                             {
                                 {"unbound", &options.unbound},
                                 {"unboundCheckconf", &options.checkconf},
                                 {"unboundControl", &options.control},
                                 {"resolverConf", &options.resolver_conf},
                                 {"confTemplate", &options.conf_template_path},
                                 {"exceptionsZonePath", &options.exceptions_zone},
                                 {"blocksZonePath", &options.blocks_zone},
                                 {"candidateDir", &options.candidate_dir},
                             },
                             error)) {
    return nullptr;
  }

  const auto values = document.find("templateValues");
  if (values != document.end() && !values->is_null()) {
    if (!values->is_object()) {
      error = R"("templateValues" must be an object)";
      return nullptr;
    }
    for (auto entry = values->begin(); entry != values->end(); ++entry) {
      if (!entry.value().is_string()) {
        error = "every templateValues entry must be a string: " + entry.key();
        return nullptr;
      }
      options.template_values[entry.key()] = entry.value().get<std::string>();
    }
  }

  int command_seconds = 0;
  int confirm_seconds = 0;
  if (!read_optional_int(document, "commandTimeoutSeconds", 60, command_seconds, error) ||
      !read_optional_int(document, "confirmTimeoutSeconds", 8, confirm_seconds, error)) {
    return nullptr;
  }
  options.command_timeout = std::chrono::seconds(command_seconds);
  options.confirm_timeout = std::chrono::seconds(confirm_seconds);

  if (!read_probe(document, options, error)) {
    return nullptr;
  }
  error.clear();
  return config;
}

}  // namespace gatekeeper
