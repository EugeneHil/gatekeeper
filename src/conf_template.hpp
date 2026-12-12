#ifndef GATEKEEPER_CONF_TEMPLATE_HPP
#define GATEKEEPER_CONF_TEMPLATE_HPP

#include <map>
#include <string>

namespace gatekeeper {

// Fills {{name}} placeholders the same way the DNS lab does (tests/integration/dns/run.py):
// every {{name}} is replaced by values[name], and a substitution result is never
// expanded again. Unknown names and placeholders left behind are errors, because a
// half-rendered resolver config must never reach the validator.
bool render_template(const std::string& text, const std::map<std::string, std::string>& values,
                     std::string& out, std::string& error);

}  // namespace gatekeeper

#endif
