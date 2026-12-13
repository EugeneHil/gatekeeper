#include "conf_template.hpp"

#include <algorithm>
#include <regex>
#include <utility>

namespace gatekeeper {
namespace {

const std::regex& placeholder_pattern() {
  static const std::regex pattern(R"(\{\{(\w+)\}\})");
  return pattern;
}

}  // namespace

bool render_template(const std::string& text, const std::map<std::string, std::string>& values,
                     std::string& out, std::string& error) {
  out.clear();
  std::smatch last;
  bool any = false;
  for (auto it = std::sregex_iterator(text.begin(), text.end(), placeholder_pattern());
       it != std::sregex_iterator(); ++it) {
    out += it->prefix().str();
    const auto found = values.find((*it)[1]);
    if (found == values.end()) {
      error = "no value for placeholder {{" + it->str(1) + "}}";
      out.clear();
      return false;
    }
    // The value lands verbatim in the resolver config; a control byte would
    // let it inject lines of its own. Paths and addresses have none.
    const bool control_byte = std::any_of(found->second.begin(), found->second.end(), [](char c) {
      const auto byte = static_cast<unsigned char>(c);
      return byte < 0x20U || byte == 0x7FU;
    });
    if (control_byte) {
      error = "the value for placeholder {{" + it->str(1) +
              "}} holds a control character and would corrupt the resolver config";
      out.clear();
      return false;
    }
    out += found->second;
    last = *it;
    any = true;
  }
  out += any ? last.suffix().str() : text;
  std::smatch leftover;
  if (std::regex_search(out, leftover, placeholder_pattern())) {
    error = "placeholder not filled: " + leftover[0].str();
    out.clear();
    return false;
  }
  error.clear();
  return true;
}

}  // namespace gatekeeper
