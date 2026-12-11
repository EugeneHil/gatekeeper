#include <cstdio>
#include <exception>
#include <string>

#include "policy_store.hpp"

int main(int argc, char** argv) {
  try {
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
  } catch (const std::exception& exc) {
    std::fprintf(stderr, "unexpected error: %s\n", exc.what());
    return 2;
  }
  std::fprintf(stderr, "usage: gatekeeper policy check <policy.json>\n");
  return 2;
}
