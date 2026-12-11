#include <cstdio>
#include <string>

#include "policy_store.hpp"

int main(int argc, char** argv) {
  if (argc == 4 && std::string(argv[1]) == "policy" && std::string(argv[2]) == "check") {
    gatekeeper::PolicyStore store(argv[3]);
    std::string error;
    if (store.load(error)) {
      std::printf("policy OK\n");
      return 0;
    }
    std::fprintf(stderr, "policy invalid: %s\n", error.c_str());
    return 1;
  }
  std::fprintf(stderr, "usage: gatekeeper policy check <policy.json>\n");
  return 2;
}
