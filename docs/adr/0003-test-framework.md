# ADR 0003: Test framework

## Status

Proposed (2026-12-11).

## Context

AGENTS.md mandates Guardian TDD: observe a failing test before production
changes. GK-3 therefore needs a C++ test framework from the first policy test
on. The approved stack is C++17, CMake and vcpkg. The development machine is
this macOS host with CMake 4.4.4 and Ninja; CI adds Windows and macOS runners.
Guardian server and core already test with GoogleTest v1.17.0, obtained
through CMake FetchContent. The vcpkg manifest of `guardian-server` lists
OpenSSL alone.

## Decision

Use GoogleTest v1.17.0, obtained by CMake FetchContent exactly as
`guardian-server` does it: an option-gated tests target linked against
`GTest::gtest_main`, discovered with `gtest_discover_tests`. The pin and the
wiring stay identical to Guardian so review experience and idioms transfer
one to one.

The plan names vcpkg for the stack. Gatekeeper follows what Guardian builds
rather than the wording: the test framework comes through FetchContent on
every platform, and the vcpkg manifest stays for libraries the service itself
needs. The owner confirms this reading when accepting the record.

Rejected:

- Catch2 and doctest: fine frameworks, but they would make Gatekeeper the odd
  one out in the Guardian family for no compensating benefit.
- A hand-rolled assert harness: no test discovery for CTest, weak assertion
  output, more code to maintain.

## Consequences

- Configure-time network access to download the GoogleTest checkout. This is
  already the case for Guardian builds and CI runners.
- The coverage script excludes `tests/` from the measured set.
- The framework enters the build only behind the tests option, so a plain
  library consumer never pulls it in.
- The vcpkg manifest lists no dependencies yet. It stays reserved for
  libraries the service itself needs; the test framework rides FetchContent
  on every platform alike.
