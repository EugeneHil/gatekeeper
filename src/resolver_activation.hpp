#ifndef GATEKEEPER_RESOLVER_ACTIVATION_HPP
#define GATEKEEPER_RESOLVER_ACTIVATION_HPP

#include <string>

namespace gatekeeper {

// Whether unbound-checkconf accepted a config: exit 0, and no error or warning
// in what it printed. Unbound 1.26.3 on Windows exits 0 on a malformed and on a
// missing policy file and reports them on standard error (ADR 0002), so the
// exit status alone proves nothing.
bool checkconf_accepted(int exit_code, const std::string& output);

}  // namespace gatekeeper

#endif
