#include <cstdio>

int main(int argc, char** argv) {
  if (argc < 2) {
    std::fprintf(stderr, "usage: gatekeeper <command>\n");
    return 2;
  }
  std::fprintf(stderr, "unknown command: %s\n", argv[1]);
  return 2;
}
