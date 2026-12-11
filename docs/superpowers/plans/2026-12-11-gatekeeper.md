# Gatekeeper implementation plan

**Goal** — Give one enrolled Bridger device predictable domain filtering over WireGuard, with an immediate rollback to its previous DNS configuration.

**Approved scope** — A private DNS service on the VPN network. Keep the existing tunnel and use a mature resolver for DNS protocol handling. Gatekeeper manages policy and decisions. DNS queries indicate lookups, not page visits. Full URL filtering, HTTPS inspection and file scanning require separate designs.

## GK-1 · Establish the private repository

- [x] Create private EugeneHil/gatekeeper with develop as default and main for releases. Use a topic branch for this plan.
- [x] Port Guardian secret exclusions, Conventional Commits, local checks, Gitleaks history scan and weekly Dependabot updates. Store the Guardian ruleset templates.
- [ ] Verify repository and gitleaks checks on the PR. Review and squash into develop.
- [ ] When available, activate both rulesets, add repository and build jobs to required checks, and verify secret scanning and push protection separately. GitHub rejected rulesets (403) and secret scanning (422) at bootstrap. Apply AGENTS.md manually meanwhile.

See the [handoff](../../HANDOFF.md) for the approved Windows topology, port assignments and recovery procedure.

## GK-2 · Validate the network design in a lab

- [ ] Record the VPN host OS, existing resolver, occupied ports, peer addressing, split routes, IPv6 and DNS ownership in docs/adr/0001-dns-topology.md. Use synthetic addresses. Verify Bridger imports DNS and routes on Mac and iPhone.
- [ ] Compare resolver policy support, atomic reload and rollback on that OS. Document the resolver choice and each dependency in an ADR. Use the Guardian C++17/CMake/vcpkg stack for custom components.
- [ ] In tests/integration/dns, show a failing private resolution probe. Bind a lab resolver to the tunnel address, restrict UDP and TCP 53 to VPN peers, and route that address through the tunnel. Verify both transports from a peer and rejection from outside.
- [ ] Confirm the VPN endpoint resolves before connection and the prior resolver returns after disconnect. Commit the reproducible lab fixture and results.

## GK-3 · Deliver one domain policy

- [x] Add failing tests in tests/policy for exact names, subdomains, label boundaries, case, trailing dots, invalid rules and explicit allow exceptions. Example: block example.test and its children, allow safe.example.test, preserve otherexample.test.
- [x] Implement src/policy and config.example.json. Normalize names, select the most specific matching rule, reject conflicting duplicates and allow unmatched names. Validate before atomic activation. Retain the last valid policy on errors.
- [ ] Test A and AAAA queries with controlled upstream records. Return NXDOMAIN for blocked names. Verify cache invalidation on policy changes and distinguish upstream failure from a block.
- [x] Extend .github/workflows/ci.yml with host builds, Windows and macOS coverage where supported, Debug and Release tests, warnings as errors, clang-format, clang-tidy and the Guardian 80% line coverage gate. Run CMake presets, CTest and scripts/coverage.sh before the PR.

Progress 2026-12-11: the policy engine, the validating store with last-valid retention, atomic file activation and the RPZ renderer are implemented and covered by 25 unit tests; [ADR 0003](../../adr/0003-test-framework.md) and [ADR 0004](../../adr/0004-json-library.md) propose the test framework and JSON library. CI runs the Windows and macOS builds. The renderer writes the record format the DNS lab verified, with a bare and a wildcard trigger inside its zone for every rule, and validation rejects an exception that covers a blocked name. Files written by the renderer passed all 25 lab checks on loopback with Unbound 1.22.0. The third item stays open: the service does not yet validate candidate files with `unbound-checkconf` before each rename and reload, as ADR 0002 requires, and does not drive the resolver.

## GK-4 · Management and pilot on Mac and iPhone

- [ ] Test SQLite migration and rollback, then persist versioned policies and aggregate counters. Reject invalid updates atomically and retain the last good version across restarts.
- [ ] Implement GatekeeperServer lifecycle and a Guardian-style web panel on https://192.168.137.1:9444. Test authenticated policy editing, session expiry, CSRF rejection, audit entries, restart and refusal to bind publicly when the VPN interface disappears.

- [ ] Test peer isolation, unknown peers, expired mappings and forged source addresses before implementing per-peer policies. Use unique tunnel addresses bound to WireGuard peers. Start with one opt-in profile.
- [ ] Add aggregate allow, deny and error counters. Test that raw queries, credentials and client addresses stay out of default logs. Keep administration on the management VPN with authenticated TLS.
- [ ] Record reconnect, sleep, Wi-Fi to cellular, resolver outage, encrypted DNS bypass and rollback results in docs/runbooks/pilot.md. Restore the original profile and confirm connectivity. Document observed limits before expanding enrollment.
- [ ] Review the pilot. Decide whether category lists, a management panel or an explicit web proxy is justified by observed needs.

## GK-5 · Release safely

- [ ] Adapt Guardian Server packaging to the confirmed host in .github/workflows/deploy.yml. Build and test a versioned artifact, verify integrity, and rehearse upgrade, health check and rollback in staging.
- [ ] Use a develop to main release PR and a vX.Y.Z tag. Limit deployment credentials to the release environment. Verify the target host key and keep prior artifacts and policy versions for recovery.
