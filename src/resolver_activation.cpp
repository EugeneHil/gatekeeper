#include "resolver_activation.hpp"

#include <regex>

namespace gatekeeper {

bool checkconf_accepted(int exit_code, const std::string& output) {
  static const std::regex report(R"(\b(error|warning): )");
  return exit_code == 0 && !std::regex_search(output, report);
}

}  // namespace gatekeeper
