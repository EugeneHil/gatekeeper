# Gatekeeper

Secure web gateway for the Guardian family. The approved first milestone filters DNS for enrolled Bridger devices on a WireGuard network.

[App icon](docs/design/gatekeeper-icon.png) · [Architecture](docs/design/service-architecture.md) · [Start here](docs/HANDOFF.md) · [Implementation plan](docs/superpowers/plans/2026-12-11-gatekeeper.md) · [Contribution rules](AGENTS.md)

Install local checks with `python -m pre_commit install --install-hooks` and `python -m pre_commit install --hook-type pre-push --install-hooks`. Run `python -m pre_commit run --all-files` on a topic branch.

## Build and checks

CMake presets drive every build. `cmake --preset macos` (Windows: `windows`, Linux: `linux`), then `cmake --build --preset <name>` and `ctest --preset <name>`. `scripts/lint.sh` runs clang-format and clang-tidy; `scripts/coverage.sh` gates line coverage at 80% on macOS.

The `sanitize` preset builds the unit tests and the service with AddressSanitizer plus UndefinedBehaviorSanitizer on macOS and Linux (MSVC has no UBSan, so Windows has no such preset); undefined behavior aborts instead of being logged. The `thread-sanitize` preset runs ThreadSanitizer alone, which cannot share instrumentation with the sanitizer preset. Run the DNS lab against a sanitized binary with `GATEKEEPER_BIN="$PWD/build/sanitize/gatekeeper" python3 tests/integration/dns/run_tests.py`.
