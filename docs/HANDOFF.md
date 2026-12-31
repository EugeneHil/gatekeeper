# Gatekeeper engineering handoff

## Start here

The owner approved a DNS-first pilot on the Windows VPS shared with Guardian Server and WireGuard. This repository contains the plan and engineering checks. The service and DNS lab are in place. The pilot awaits Mac and iPhone verification. Read [AGENTS.md](../AGENTS.md), the [service architecture](design/service-architecture.md) and the [implementation checklist](superpowers/plans/2026-12-11-gatekeeper.md). Update the checklist and this handoff in each PR.

[ADR 0001](adr/0001-dns-topology.md) and [ADR 0002](adr/0002-resolver-selection.md) are Proposed. They record the topology baseline and select Unbound. A loopback run on macOS with Unbound 1.22.0 passed the resolver checks that need no tunnel; its transcript is in [tests/integration/dns](../tests/integration/dns). Confirm every item ADR 0001 marks unverified, then pass the verification list in ADR 0002 on the host before accepting that choice or superseding it.

Use Russian with the owner and English in Git. For authorized GitHub work use EugeneHil and commit as EugeneHil <7253357+EugeneHil@users.noreply.github.com>. Visibility is the owner's call; sessions never change repository settings. Never run Guardian's public bootstrap script. Verify visibility and the current base before pushing.

From a clean checkout after PR #1 merges, with Git, Python and pre-commit installed, run the following.

```powershell
git fetch origin
git switch -c feature/GK-2-dns-lab origin/develop
python -m pre_commit install --install-hooks
python -m pre_commit install --hook-type pre-push --install-hooks
python -m pre_commit run --all-files
```

Check for an existing GK-2 branch or PR before creating one. Use the repository root as the working directory. With Superpowers available, use TDD and verification before completion. Check version-matched documentation via Context7 when selecting dependencies.

## Approved target and observed baseline

| Item | Decision or observation |
| --- | --- |
| Service | Separate Windows service GatekeeperServer, own config, database, logs and rollback |
| Stack | C++17, CMake, vcpkg, SQLite for policy and aggregate counters, Guardian-style web panel |
| WireGuard | wg-server, 192.168.137.1/24, active IPv4 NAT for 192.168.137.0/24, IPv4 forwarding enabled, IPv6 forwarding disabled |
| Peer | One observed server-side allowed address 192.168.137.2/32. Device identity and client routes remain unverified. |
| DNS | Bind 192.168.137.1 on UDP and TCP 53. Both observed free. Host upstream candidates 8.8.8.8, 8.8.4.4 and 1.1.1.1. Avoid forwarding back to Gatekeeper. |
| Admin | HTTPS on 192.168.137.1 TCP 9445. Set panel.port explicitly. On 2026-12-31 the exclusive bind succeeded and was released. Herald listens on TCP 9444 and Python owns TCP 9443. |
| Guardian | Existing process listens on 0.0.0.0 TCP 8443. Preserve its firewall rules and verify health before and after the pilot. |

No Gatekeeper service, listener, firewall rule or client change has been deployed. Recheck all bindings before installation. If the VPN interface is absent, wait or fail closed for the listener. Never fall back to wildcard binding. Restrict inbound DNS to enrolled VPN peers and HTTPS to authorized admin peers on wg-server. Verify denial from outside the VPN. Keep host DNS, NAT, Guardian and other peers unchanged during the pilot.

## First deliverable

Open a GK-2 PR with docs/adr/0001-dns-topology.md, a resolver decision record, an isolated tests/integration/dns fixture and a reproducible test transcript with synthetic names and addresses. Use a disposable lab, keeping the live VPS out of CI. Evaluate Windows support, license, DNS over TCP and UDP, client identity preservation, policy reload, caching and failure recovery. Record an ADR before adding SQLite or any other dependency.

On 2026-12-11 Bridger on GitHub had no tunnel code. Its `develop` branch (c999e00) held documents and tooling only, and the open native foundation PR (539022a) added a placeholder view without a tunnel provider, DNS or route code. Nothing imports DNS or routes from a profile yet. Recheck the client before relying on profile import. Prove the lab with a controlled WireGuard client if Bridger is pending. Keep the two-device acceptance items open until tested on actual Mac and iPhone clients with separate peer addresses. Never copy a live profile or key into the repository. Test DNS selection, routes to the resolver, A and AAAA, reconnect and rollback. Browser encrypted DNS and cached answers can bypass domain decisions.

The [DNS fixture](../tests/integration/dns/README.md) gives the commands for the resolver host, `run.py serve --listen 192.168.137.1 --port 53 --allow 192.168.137.0/24`, and for a peer, `run.py probe --target 192.168.137.1:53`. It needs Unbound, Python and `openssl` on `PATH` on the host; neither `unbound-control-setup` script is used. Neither command has run on the host or through the tunnel. Before that session, `python tests/integration/dns/host_baseline.py > baseline.md` records the host rows ADR 0001 marks unverified. It only reads, and its output stays outside Git. CI runs the lab on GitHub's Ubuntu and Windows runners; see the [lab README](../tests/integration/dns/README.md) for what that showed about Unbound 1.26.3 on Windows. The loopback run already changed the resolver record: each policy rule needs two RPZ records, and Gatekeeper has to run `unbound-checkconf` on a candidate before every reload.

The [pilot runbook](runbooks/pilot.md) now includes the optional exclusive
bind check, source-bound UDP and TCP probes and a per-device evidence table.
The [DNS lab](../tests/integration/dns/README.md) distinguishes DNS REFUSED
from firewall silence. Confirm the outside route and firewall drops on the
pilot network before enrolling a client.

## Pilot and recovery

**2026-12-31. Paused at [pilot preconditions](runbooks/pilot.md#0-preconditions-host), before installation.** The owner approved the pilot. Gatekeeper has no live listener or service. Client settings and firewall rules are unchanged. Resume with client verification under [ADR 0001](adr/0001-dns-topology.md#unverified-items).

Verified on the Windows Server 2022 host (build 20348):

- The WireGuard tunnel service starts automatically and was running. The tunnel owned the expected address. IPv4 NAT and forwarding were active and IPv6 forwarding was disabled. The peer address was reachable. That observation alone cannot identify the device.
- No local DNS listener was found on port 53. The host uses resolvers on its uplink. The baseline collector bound and released UDP 53, TCP 53 and TCP 9445 exclusively on the tunnel. Herald still owns TCP 9444. Set the panel port explicitly to 9445.
- Guardian returned HTTP 200 on HTTPS `/healthz` at TCP 8443. The Unbound 1.26.3 installer SHA-256 matched the value published by NLnet Labs.

Before installation, check the following separately on the Mac and iPhone:

1. Identify which device uses the observed peer address. Record the OS and Bridger build, original DNS servers and routes outside Git. Resolve the VPN endpoint and identify the interface used to reach the resolver.
2. With the existing tunnel connected, verify the peer address, handshake and route to the gateway. Check the selected DNS servers and interfaces for IPv4 and IPv6. Observe whether DNS can bypass the tunnel. After disconnecting, confirm the original routes and DNS resolution return.
3. Once both client records are complete, repeat the exclusive binds and Guardian health check immediately before installation. Before enrolling one opt-in client, verify outside-VPN rejection over UDP and TCP. Follow the runbook for source-bound probes, network transitions and rollback.

Follow the approved pilot scope. Record the original client DNS and route settings outside Git. Start with one opt-in client. Verify VPN handshake, allowed and blocked synthetic lookups, authenticated admin access, and Guardian health. On failure restore the previous client DNS and routes first, reconnect, verify baseline resolution, then stop Gatekeeper and remove only its own firewall rules. Recheck Guardian and VPN health. Postpone release until the rollback rehearsal passes.

Guardian reference material is optional for orientation. See guardian-server/CLAUDE.md, its .github/workflows and docs/vps-setup.md, guardian-core/tooling/github and bridger/docs/superpowers. Apply this repository's settings and service names.

## GK-3 progress

The domain policy engine and its store exist in src/policy with 25 passing unit tests, including the atomic file activation with rollback and the RPZ renderer in the record format the DNS lab verified. [ADR 0003](adr/0003-test-framework.md) and [ADR 0004](adr/0004-json-library.md) propose GoogleTest and nlohmann_json through the same FetchContent pins Guardian uses.

Since 2026-12-12 the resolver side of activation is built and tested in the lab: `src/resolver_activation` validates candidates with `unbound-checkconf` under the strict rule the Windows 1.26.3 run taught (exit 0 counts for nothing while it prints an error or warning), renames them into place, reloads, waits for the control channel and confirms the policy in force with a DNS probe that tells a policy NXDOMAIN from an upstream SERVFAIL. `src/resolver_manager` restarts a dead resolver with its last known-good zone files before every activation. The `gatekeeper resolver start|stop|status|activate` commands drive it from the CLI, and the DNS lab exercises the whole sequence end to end on Ubuntu, Windows and macOS; see the [lab README](../tests/integration/dns/README.md). Still open for the pilot: run this on the host, as a service, behind the tunnel, and confirm the ADR 0002 verification list there.

GK-4 store and lifecycle, 2026-12-12: SQLite ([ADR 0005](adr/0005-sqlite-persistence.md), the amalgamation pinned by hash through FetchContent) holds versioned policies and per-day aggregate counters with retention; migrations are forward-only and transactional. `GatekeeperServer` recovers the last good policy from the database on boot, applies source changes atomically (activate on the resolver first, persist only on acceptance), samples counters from `unbound-control stats_noreset` ([ADR 0006](adr/0006-aggregate-counters.md); the lab transcripts record the RPZ counter names per resolver version) and shuts down without taking DNS away. The daemon loop is `gatekeeper serve --config SERVICE.json`. The same-day list below records what was open then; the panel, the per-peer policies and the log privacy tests are all merged now. Since the same day: an append-only audit trail ([`src/audit_log`](../src/audit_log.hpp)) records the service's decisions with no free-form field a query name could slip into, and [ADR 0007](adr/0007-web-panel-and-peer-policies.md) recorded the panel design; the owner accepted it on 2026-12-27 and the panel is built: HTTPS with a first-run self-signed certificate, a bounded HTTP/1.1 subset, one session with CSRF, the operator password as PBKDF2 in schema version two, and the routes status, policy, counters and audit. An operator edit goes through the service's validated activation path; a first run prints the generated operator password to the service's stderr once. Per-peer policies use server-level RPZ tags under ADR 0008. Verify the two-peer lab before deployment. Since 2026-12-27 `prune_counters` takes the day it counts back from (empty means now), so the retention test reads no clock; the clock-bound test had failed CI since 2026-12-20, hidden by the Actions billing block.


GK-4 per-peer policies, 2026-12-27: the resolver is the enforcement point ([ADR 0007](adr/0007-web-panel-and-peer-policies.md), point 5). The service reads an optional `peersSourcePath` (a JSON array of `{"address", "policy"}` objects, `policy` being a policy document or `"active"` for the resolver's own policy) and activates every peer's RPZ pair through the same validated path as the resolver's own pair: render, `unbound-checkconf` under the exit-0-and-no-reports rule, rename, reload, confirm, roll back. The template needs two placeholders, `{{peer_access}}` in its server section and `{{peer_views}}` after it; the second placeholder retains its historical name and now holds server-level tagged RPZ sections. ADR 0008 assigns each enrolled address a unique tag via access-control-tag. Both zones carry that tag. The global pair stays empty during per-peer operation. Unknown addresses resolve freely. Removing a peer removes its mapping and both zones. Removing the last peer restores global policy. The loopback lab verifies distinct policies, unknown addresses and live withdrawal. The tag matrix also covers an untagged base zone. The panel manages the peers source through `/peers`, `/peers/enroll` and `/peers/withdraw` on the same validated path (see the route table below). Still open for the pilot: the WireGuard side of the isolation tests (expired mappings, forged source addresses) and a per-peer probe from the peer itself.

The counter lab waits for the CLI to report service startup after its first statistics sample. DNS readiness can precede that sample.

Concurrent local DNS labs use separate loopback port blocks. Explicit port settings and serve retain the fixed defaults.

The service lab now checks global policy restoration after the last peer leaves and re-enrolment of the same address with a different policy.

### Panel routes and contracts

Panel server tests bind loopback on an OS-assigned port and connect to the
address reported by the listener. The service still requires a positive
configured port and defaults to 9444.

All routes speak the panel's bounded HTTP/1.1 subset over HTTPS; `Connection: close` on every answer, query strings and fragments refused as 400, bodies over the bound as 413. The session cookie is `gk_session` (HttpOnly, SameSite=Strict, Secure, 30 min); every state-changing POST needs the session **and** the per-session `csrf` form field.

| Route | Methods | Before the session | Contract |
| --- | --- | --- | --- |
| `/login` | GET, POST | yes | GET: the form with a one-time pre-session token (cookie `gk_login`, echoed as `token`). POST `token`, `password`: 303 to `/status` with a fresh session, or 401 `the password or the login token is wrong`. Five failures lock the source for 15 minutes. A locked source receives 429 |
| `/password` | GET, POST | no; POST needs CSRF | POST `current_password` and `new_password` (at least 12 characters, different from the current password). Success ends the session and redirects to `/login` |
| `/logout` | POST | no, CSRF | 303 to `/login`, session ended |
| `/status` | GET | no | JSON `{panel:"running", bound:"ip:port", tls:true, policy_version:number, session_open:bool}` |
| `/policy` | GET, POST | no; POST needs CSRF | GET: the form with the policy text. POST `policy` (a policy document): through the service's validated activation path - 303 back on acceptance, 4xx when the resolver or the store refuses; `policy.rejected` lands in the audit |
| `/peers` | GET | no | The accepted peers from the store (address, policy version reference), the enrolment form (an IPv4 address that is neither the wildcard nor the broadcast, the active policy or a stored version) and a withdraw form per peer. The routes exist only while the service config carries a `peersSourcePath`; without one they answer 404 |
| `/peers/enroll` | POST | no, CSRF | POST `address`, `policy` (`active` or `version:N`): the peers source is rewritten (a re-enrolment replaces the peer's policy) and applied through the service's validated activation path - the page on acceptance, 409 with the service's detail on a refusal while the source keeps the new text for the next successful tick; `panel.peers_update` lands in the audit |
| `/peers/withdraw` | POST | no, CSRF | POST `address`: the peer leaves the peers source the same way; an address that is not enrolled answers 400 |
| `/counters` | GET | no | JSON array of `{day, allow, deny, error}` per policy version and day; a counter the resolver cannot report is absent, never zero-filled |
| `/audit` | GET | no | JSON array of the audit records (named fields only; see `src/audit_log`) |

Status codes outside the table: 401 `the session is missing or expired` on any non-login route without a session; 403 `the CSRF token is missing or wrong`; 404 `no such route`; 405 for PUT; 400 for another method or a malformed request.

Panel verification before #16 and #24 (macOS, 2026-12-29): line coverage **82.64 %** (gate 80 %), `sanitize` 166/166, `thread-sanitize` 165/166 - the one failure was the `state_`/`last_error_` race between `start()` and `poll()` that #16 closed, merged into develop.

Panel verification after #16 and #24 (macOS, 2026-12-30, develop 935f4c9): line coverage **83.64 %** (gate 80 %), `sanitize` **201/201**, `thread-sanitize` **402/402** - green on two consecutive full-suite runs; the first TSan run after the build had nine panel socket failures that never reproduced, the same shape the #13 closing numbers recorded.

The [per-peer probe](../tests/integration/dns/README.md#per-peer-policy-probes)
checks synthetic A and AAAA answers over both transports from the specified
source. The service lab rejects an invalid peer update, resets the resolver
zones, recovers the last good peer policy from SQLite and withdraws it.
WireGuard source validation and client transitions remain pilot checks.

## GK-5 readiness

The Windows loopback upgrade from v0.1.0 and rollback are recorded in the release runbook. Recovery now preserves the active version when the policy source is unchanged.

The manual release workflow checks an annotated tag on a mainline merge,
verifies the Windows ZIP against the build and publishes it with SHA256SUMS.
Use `scripts/verify_windows_package.py` before unpacking. The loopback
rehearsal checks CLI resolver status, DNS, policy and counter recovery.

The rehearsal material is ready on paper: [docs/runbooks/pilot.md](runbooks/pilot.md) (install, first run, per-client verification, rollback, uninstall, the observed limits) and [docs/runbooks/release.md](runbooks/release.md) (semver on main, the release PR rules, artifact naming and hashing, the rollback shape). The pilot awaits client verification and the release awaits the pilot results. The manual artifact workflow (#21) builds and hashes the Windows package. Host deployment awaits a credential design.
