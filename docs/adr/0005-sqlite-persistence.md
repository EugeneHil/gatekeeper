# ADR 0005: SQLite for policies and counters

## Status

Proposed (2026-12-12). The approved target names SQLite already ("C++17, CMake,
vcpkg, SQLite for policy and aggregate counters", handoff), so this record
selects the pin and the build route, not the library.

## Context

GK-4 persists versioned policies and aggregate allow, deny and error counters
with retention. The engine has to survive restarts, apply migrations forward
only, and leave the database untouched when a migration or a write fails
midway. The build has to work on Windows, macOS and Ubuntu with the existing
presets: `ci.yml` builds macOS with Homebrew LLVM and Ninja only, and the
macOS preset carries no vcpkg toolchain.

[ADR 0003](0003-test-framework.md) recorded the family reading: FetchContent
carries what every build needs, and the vcpkg manifest stays reserved for
libraries the service itself needs. A server-side library that every preset
compiles fits FetchContent better than a manifest entry that only the Windows
preset could resolve.

## Decision

Use the SQLite amalgamation, release 3.50.4, through CMake FetchContent:

- URL `https://www.sqlite.org/2025/sqlite-amalgamation-3500400.zip`,
  pinned with `URL_HASH SHA256=1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032`
  (read from the downloaded archive on 2026-12-12).
- The gatekeeper build compiles `sqlite3.c` from the populated source into a
  static library target, with `SQLITE_OMIT_LOAD_EXTENSION`,
  `SQLITE_OMIT_DEPRECATED`, `SQLITE_THREADSAFE=1` (serialized) and
  `SQLITE_DEFAULT_FOREIGN_KEYS=1`. No other build knobs until a measurement
  asks for one.
- Gatekeeper talks to it through the C API in `sqlite3.h` behind a thin RAII
  wrapper in `src/store`; no ORM and no C++ wrapper library.

Rejected:

- vcpkg `sqlite3`: the macOS preset has no vcpkg toolchain, so the manifest
  route would build on Windows only. The manifest stays empty; [ADR
  0003](0003-test-framework.md) already answered for that reading, and this
  record asks the owner to confirm that reading extends to a server library.
- A hand-rolled flat-file store: versioned policies and counters need
  transactional multi-row writes, forward-only migrations and a format that
  survives a crash mid-write; hand-rolling that is exactly where silent data
  loss lives.
- sqlite_modern_cpp and SQLiteCpp: wrapper libraries that would add a second
  pin per family project for what fifty lines of RAII cover.

## Consequences

- One more configure-time download, from sqlite.org instead of GitHub. The
  hash pin makes it reproducible; CI runners already allow the other
  FetchContent downloads.
- The store owns its schema migrations (forward only, one transaction per
  migration); SQLite's own file format is backward compatible.
- `PRAGMA journal_mode=WAL` and `PRAGMA synchronous=FULL` at open, so a crash
  leaves a readable database and every acknowledged write is durable.
- The database file and its WAL sidecars stay next to the service state and
  outside Git, like every other runtime artifact.

## Sources

- SQLite amalgamation archive: https://www.sqlite.org/download.html
- `PRAGMA journal_mode` and durability: https://www.sqlite.org/pragma.html
- FetchContent with URL and hash: CMake module FetchContent documentation
