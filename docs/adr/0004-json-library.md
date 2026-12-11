# ADR 0004: JSON library

## Status

Proposed (2026-12-11).

## Context

The policy store reads versioned JSON policy files and `config.example.json`
defines the service configuration shape. GK-3 needs a JSON parser that
reports malformed input precisely, rejects unknown or missing fields and
keeps values intact for validation before activation. Guardian server and
core already parse JSON with nlohmann_json v3.12.0 through CMake
FetchContent.

## Decision

Use nlohmann_json v3.12.0 via FetchContent, the same pin Guardian uses.
Parsing goes through `nlohmann::json::parse` with exception-based error
reporting, converted by the policy loader into validation errors.

Rejected:

- A hand-rolled parser: the policy format is small, but string escaping,
  number and duplicate-key semantics are exactly where silent bugs live.
- RapidJSON: fast, but effectively unmaintained and no Guardian parity.
- simdjson: built for high-throughput scanning, not for small validated
  documents; DOM-style mutation and serialization are secondary there.

## Consequences

- One more configure-time FetchContent download, same as Guardian.
- Policy validation stays in `src/policy`: the library parses syntax, the
  policy layer owns semantic rules such as normalization, duplicates and
  label boundaries.
