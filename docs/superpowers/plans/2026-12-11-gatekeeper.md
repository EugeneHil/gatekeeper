# Gatekeeper implementation plan

**Goal** — Give one enrolled Bridger device predictable domain filtering over WireGuard, with an immediate rollback to its previous DNS configuration.

**Approved scope** — A private DNS service on the VPN network. Keep the existing tunnel and use a mature resolver for DNS protocol handling. Gatekeeper manages policy and decisions. DNS queries indicate lookups, not page visits. Full URL filtering, HTTPS inspection and file scanning require separate designs.

## GK-1 · Establish the private repository

- [x] Create private EugeneHil/gatekeeper with develop as default and main for releases. Use a topic branch for this plan.
- [x] Port Guardian secret exclusions, Conventional Commits, local checks, Gitleaks history scan and weekly Dependabot updates. Store the Guardian ruleset templates.
- [x] Verify repository and gitleaks checks on the PR. Review and squash into develop.
- [ ] When available, activate both rulesets, add repository and build jobs to required checks, and verify secret scanning and push protection separately. GitHub rejected rulesets (403) and secret scanning (422) at bootstrap. Apply AGENTS.md manually meanwhile.

See the [handoff](../../HANDOFF.md) for the approved Windows topology, port assignments and recovery procedure.

## GK-2 · Validate the network design in a lab

- [ ] Record the VPN host OS, existing resolver, occupied ports, peer addressing, split routes, IPv6 and DNS ownership in docs/adr/0001-dns-topology.md. Use synthetic addresses. Verify Bridger imports DNS and routes on Mac and iPhone.
- [ ] Compare resolver policy support, atomic reload and rollback on that OS. Document the resolver choice and each dependency in an ADR. Use the Guardian C++17/CMake/vcpkg stack for custom components.
- [ ] In tests/integration/dns, show a failing private resolution probe. Bind a lab resolver to the tunnel address, restrict UDP and TCP 53 to VPN peers, and route that address through the tunnel. Verify both transports from a peer and rejection from outside.
- [ ] Confirm the VPN endpoint resolves before connection and the prior resolver returns after disconnect. Commit the reproducible lab fixture and results.

Progress 2026-12-11: [ADR 0001](../../adr/0001-dns-topology.md) and [ADR 0002](../../adr/0002-resolver-selection.md) remain Proposed. The `tests/integration/dns` fixture ran on loopback on macOS with Unbound 1.22.0 and passed its checks, recorded in [its transcript](../../../tests/integration/dns/transcripts/2026-12-11-macos-unbound-1.22.0-loopback.md). That run changed the resolver record three times: each rule needs a bare and a wildcard RPZ record, zone order decides before specificity, and a policy file has to pass `unbound-checkconf` before its reload, because a reload with an unreadable file stopped the resolver. Bridger has no tunnel code yet: its `develop` branch and the open native foundation PR hold a placeholder view. No item above is complete. Each one still needs the host, the tunnel or the clients.

Later on 2026-12-11 the same PR made the fixture run on Windows and added what its first CI runs showed. [CI](../../../.github/workflows/dns-lab.yml) runs the tests on GitHub's Ubuntu and Windows runners when the lab changes, and fails when a test is skipped without naming a platform. The lab passed its 25 checks on loopback on macOS with Unbound 1.22.0, on Ubuntu with 1.24.2 and on Windows Server 2025 with 1.26.3, the pilot resolver version. Two results there change what GK-3 has to build. On 1.26.3 for Windows, `unbound-checkconf` exits 0 on a malformed and on a missing policy file, and a reload of the malformed file leaves the resolver running without the blocks. The Windows installer carries no Authenticode signature. [ADR 0002](../../adr/0002-resolver-selection.md) records both. `host_baseline.py` records the host rows of [ADR 0001](../../adr/0001-dns-topology.md) in one read-only run; it has not run on the pilot host.

Preflight tools are ready for the [pilot checks](../../runbooks/pilot.md).
The Windows collector reports IPv4 and IPv6 DNS and forwarding, with an
opt-in exclusive bind test. The loopback fixture checks source selection on
both transports. Keep the four items open until the host, tunnel and both
Bridger devices have supplied the remaining evidence.

## GK-3 · Deliver one domain policy

- [x] Add failing tests in tests/policy for exact names, subdomains, label boundaries, case, trailing dots, invalid rules and explicit allow exceptions. Example: block example.test and its children, allow safe.example.test, preserve otherexample.test.
- [x] Implement src/policy and config.example.json. Normalize names, select the most specific matching rule, reject conflicting duplicates and allow unmatched names. Validate before atomic activation. Retain the last valid policy on errors.
- [x] Test A and AAAA queries with controlled upstream records. Return NXDOMAIN for blocked names. Verify cache invalidation on policy changes and distinguish upstream failure from a block.
- [x] Extend .github/workflows/ci.yml with host builds, Windows and macOS coverage where supported, Debug and Release tests, warnings as errors, clang-format, clang-tidy and the Guardian 80% line coverage gate. Run CMake presets, CTest and scripts/coverage.sh before the PR.

Progress 2026-12-11: the policy engine, the validating store with last-valid retention, atomic file activation and the RPZ renderer are implemented and covered by 25 unit tests; [ADR 0003](../../adr/0003-test-framework.md) and [ADR 0004](../../adr/0004-json-library.md) propose the test framework and JSON library. CI runs the Windows and macOS builds. The renderer writes the record format the DNS lab verified, with a bare and a wildcard trigger inside its zone for every rule, and validation rejects an exception that covers a blocked name. Files written by the renderer passed all 25 lab checks on loopback with Unbound 1.22.0. The third item stays open: the service does not yet validate candidate files with `unbound-checkconf` before each rename and reload, as ADR 0002 requires, and does not drive the resolver.

Progress 2026-12-12: the resolver side of activation is built. The service now renders candidates, validates them with `unbound-checkconf` under the strict exit-0-and-no-reports rule, renames them into place, reloads through `unbound-control`, waits for the control channel, and confirms the policy in force with a DNS probe (NXDOMAIN over UDP, confirmed over TCP, SERVFAIL reported as an upstream failure instead of a block). Any failure rolls the previous zone files back and reloads them; a dead resolver is restarted with its last known-good files before anything is attempted. `gatekeeper resolver start|stop|status|activate` drives this from the command line, and the DNS lab runs the sequence end to end against Unbound on Ubuntu, Windows and macOS (loopback). GK-3 is complete in the lab; what remains for the pilot is on the host: the service install, the tunnel, and the ADR 0002 verification list.

## GK-4 · Management and pilot on Mac and iPhone

- [x] Test SQLite migration and rollback, then persist versioned policies and aggregate counters. Reject invalid updates atomically and retain the last good version across restarts.
- [x] Implement GatekeeperServer lifecycle and a Guardian-style web panel on https://192.168.137.1:9444. Test authenticated policy editing, session expiry, CSRF rejection, audit entries, restart and refusal to bind publicly when the VPN interface disappears.

Progress 2026-12-27: ADR 0007 accepted as proposed; the panel is built per its points 1-4 and 6 (OpenSSL 3 pinned in the build, a first-run certificate, a bounded HTTP subset, sessions with CSRF on an injectable clock, the PBKDF2 operator password in schema version two, an exact-address bind that fails closed). The per-peer half of point 5 is its own work. Merged into develop on 2026-12-29 (PR #12); auth hardening (login throttling, password change) and the per-peer half of point 5 remain their own work. ADR 0008 (2026-12-29) settled the per-peer mechanism: server-level RPZ zones scoped by tags, because RPZ inside Unbound views cannot isolate.

Progress 2026-12-30: the pieces that note left open have merged. Auth hardening: login throttling and the operator password change (#24), and the panel state race is closed (#16). The per-peer half of point 5: server-level RPZ tags per ADR 0008 (#13), with the tags matrix (#15) and the isolation cases (#18) pinned in the lab. The counters item above: end to end against the resolver on Ubuntu and macOS (#23), log privacy in the artifacts (#22); the Windows sampling defect was the CR LF line endings `unbound-control.exe` writes, fixed in #29 on 2026-12-31, so the exact-batch case runs unskipped on every platform. The host rows of ADR 0001 and the pilot rehearsal stay open.

Progress 2026-12-12: the store and the lifecycle are built. [ADR 0005](../../adr/0005-sqlite-persistence.md) pins the SQLite amalgamation through FetchContent; migrations are forward-only, one transaction per version, and a failing migration leaves the schema where it was. The store keeps versioned policies (the newest active one survives a restart) and per-day aggregate counters with retention. [ADR 0006](../../adr/0006-aggregate-counters.md) feeds the counters from `unbound-control stats_noreset` deltas; the lab transcripts record which keys each resolver version reports (1.22.0: `num.rpz.action.*`, so deny and allow are exact; the RPZ-less case keeps deny unavailable). `GatekeeperServer` opens the store, recovers the last good policy from the database on boot, applies operator changes atomically (resolver first, persistence second), keeps the resolver serving through its own shutdown, and exposes `gatekeeper serve` as the daemon loop. The panel, per-peer policies and log privacy are the remaining GK-4 work.

Progress 2026-12-12, continued: the audit trail exists ([`src/audit_log`](../../../src/audit_log.hpp)): one JSON object per line, UTC timestamps, named fields only and no free-form message slot, so a query name or client address has nowhere to land - privacy by construction. The server audits `service.started`, `policy.activated` and `policy.rejected` decisions. [ADR 0007](../../adr/0007-web-panel-and-peer-policies.md) proposes the panel stack (OpenSSL, a minimal self-hosted HTTP layer, session/CSRF discipline, unbound views for per-peer policies) and names the open questions the owner decides; the panel itself is not built yet.

- [ ] Verify WireGuard source binding, expired mappings and forged source addresses on the pilot host. Use unique tunnel addresses bound to WireGuard peers. Start with one opt-in profile.
- [x] Verify per-peer RPZ tags (ADR 0008) with two source addresses, unknown peers and withdrawal in the DNS lab. Confirm the validated activation path and rollback in the resolver tests (PRs #13, #15 and #18).
- [x] Add aggregate allow, deny and error counters. Test that raw queries, credentials and client addresses stay out of default logs. Keep administration on the management VPN with authenticated TLS.
- [x] Check the Windows host baseline, exclusive bindings, Guardian health and Unbound installer hash. See the [pilot handoff](../../HANDOFF.md#pilot-and-recovery).
- [ ] Confirm peer identity, DNS paths and routes on the Mac and iPhone before installation.
- [ ] Record reconnect, sleep, Wi-Fi to cellular, resolver outage, encrypted DNS bypass and rollback results in docs/runbooks/pilot.md. Restore the original profile and confirm connectivity. Document observed limits before expanding enrollment.

Runbooks 2026-12-12: [docs/runbooks/pilot.md](../../runbooks/pilot.md) holds the rehearsal (preconditions, install, first run, per-client verification, rollback, uninstall) with the host steps marked for the owner, and [docs/runbooks/release.md](../../runbooks/release.md) holds the versioning scheme and the release checklist for the develop-to-main PR. The results sections fill in during the rehearsal; the deploy workflow stays unwritten until the ADR 0001 host rows are verified.
- [ ] Review the pilot. Decide whether category lists, a management panel or an explicit web proxy is justified by observed needs.

The [per-peer probe](../../../tests/integration/dns/README.md#per-peer-policy-probes)
and [pilot runbook](../../runbooks/pilot.md) cover the DNS side of the
remaining checks. The loopback service test exercises rejection, cold
recovery and withdrawal. Keep the tunnel and device items open until
verified on the pilot network.

The counter lab waits for the service startup message before sending its measured batch.

Panel tests use an OS-assigned loopback port to avoid collisions with a running service.

Concurrent local DNS labs use separate loopback port blocks. Explicit port settings and serve retain the fixed defaults.

The service lab now checks global policy restoration after the last peer leaves and re-enrolment of the same address with a different policy.

## GK-5 · Release safely

- [ ] Adapt Guardian Server packaging to the confirmed host in .github/workflows/deploy.yml. Build and test a versioned artifact, verify integrity, and rehearse upgrade, health check and rollback in staging.
  The manual workflow verifies the complete Windows ZIP against the build and version metadata. The Windows DNS lab checks resolver status, migration and rollback from v0.1.0. Host staging and rollback remain open.
- [ ] Use a develop to main release PR and a vX.Y.Z tag. Limit deployment credentials to the release environment. Verify the target host key and keep prior artifacts and policy versions for recovery.
