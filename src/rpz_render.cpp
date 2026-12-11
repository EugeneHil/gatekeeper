#include "rpz_render.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <utility>

#include "fs_util.hpp"

namespace gatekeeper {
namespace {

std::string record_for(const Rule& rule, std::uint32_t ttl) {
  const char* target = rule.action == RuleAction::kAllow ? "rpz-passthru." : ".";
  return rule.domain + ". " + std::to_string(ttl) + " IN CNAME " + target + "\n";
}

std::string read_file_or_empty(const std::string& path, bool& exists) {
  std::error_code ec;
  exists = std::filesystem::exists(path, ec);
  if (!exists) {
    return "";
  }
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

}  // namespace

std::string rpz_zone_body(const Policy& policy, RuleAction action, std::uint32_t ttl) {
  std::string body;
  for (const Rule& rule : policy.rules()) {
    if (rule.action == action) {
      body += record_for(rule, ttl);
    }
  }
  return body;
}

std::string rpz_zone(const Policy& policy, RuleAction action, const RpzOptions& options) {
  std::ostringstream zone;
  zone << "$ORIGIN " << options.origin << "\n";
  zone << "$TTL " << options.ttl << "\n";
  zone << "@ IN SOA localhost. root.localhost. ( " << options.serial << " " << options.ttl << " "
       << options.ttl << " " << options.ttl << " " << options.ttl << " )\n";
  zone << rpz_zone_body(policy, action, options.ttl);
  return zone.str();
}

bool write_rpz_files(const Policy& policy, const RpzFiles& files, const RpzOptions& options,
                     std::string& error) {
  bool existed = false;
  const std::string previous = read_file_or_empty(files.exceptions, existed);

  std::error_code ec;
  write_file_atomic(files.exceptions, rpz_zone(policy, RuleAction::kAllow, options), ec);
  if (ec) {
    error = "cannot write exceptions zone: " + ec.message();
    return false;
  }

  write_file_atomic(files.blocks, rpz_zone(policy, RuleAction::kBlock, options), ec);
  if (ec) {
    error = "cannot write blocks zone: " + ec.message();
    // Roll the exceptions file back so the two files never disagree.
    if (existed) {
      write_file_atomic(files.exceptions, previous, ec);
    } else {
      std::error_code ignored;
      std::filesystem::remove(files.exceptions, ignored);
    }
    return false;
  }
  error.clear();
  return true;
}

std::string unbound_rpz_conf_fragment(const RpzFiles& files, const std::string& origin) {
  std::ostringstream fragment;
  fragment << "# Verify in the lab: zone names, $ORIGIN and SOA handling;\n";
  fragment << "# see the verification list in docs/adr/0002-resolver-selection.md.\n";
  fragment << "server:\n";
  fragment << "  module-config: \"respip validator iterator\"\n";
  fragment << "rpz:\n";
  fragment << "  name: \"exceptions." << origin << "\"\n";
  fragment << "  zonefile: \"" << files.exceptions << "\"\n";
  fragment << "  rpz-log: no\n";
  fragment << "rpz:\n";
  fragment << "  name: \"blocks." << origin << "\"\n";
  fragment << "  zonefile: \"" << files.blocks << "\"\n";
  fragment << "  rpz-log: no\n";
  return fragment.str();
}

}  // namespace gatekeeper
