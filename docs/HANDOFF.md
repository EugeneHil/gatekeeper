# Gatekeeper engineering handoff

## Start here

The owner approved a DNS-first pilot on the Windows VPS shared with Guardian Server and WireGuard. This repository contains the plan and engineering checks. Application development starts at GK-2 after PR #1 lands. Read [AGENTS.md](../AGENTS.md) and the [implementation checklist](superpowers/plans/2026-12-11-gatekeeper.md). Update the checklist and this handoff in each PR.

[ADR 0001](adr/0001-dns-topology.md) and [ADR 0002](adr/0002-resolver-selection.md) are Proposed. They record the topology baseline and select Unbound. A loopback run on macOS with Unbound 1.22.0 passed the resolver checks that need no tunnel; its transcript is in [tests/integration/dns](../tests/integration/dns). Confirm every item ADR 0001 marks unverified, then pass the verification list in ADR 0002 on the host before accepting that choice or superseding it.

Use Russian with the owner and English in Git. For authorized GitHub work use EugeneHil and commit as EugeneHil <7253357+EugeneHil@users.noreply.github.com>. Keep EugeneHil/gatekeeper private. Never run Guardian's public bootstrap script. Verify visibility and the current base before pushing.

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
| Admin | HTTPS on 192.168.137.1 TCP 9444. Exclusive bind succeeded on 2026-12-11 and was released. TCP 9443 is occupied. |
| Guardian | Existing process listens on 0.0.0.0 TCP 8443. Preserve its firewall rules and verify health before and after the pilot. |

No Gatekeeper service, listener, firewall rule or client change has been deployed. Recheck all bindings before installation. If the VPN interface is absent, wait or fail closed for the listener. Never fall back to wildcard binding. Restrict inbound DNS to enrolled VPN peers and HTTPS to authorized admin peers on wg-server. Verify denial from outside the VPN. Keep host DNS, NAT, Guardian and other peers unchanged during the pilot.

## First deliverable

Open a GK-2 PR with docs/adr/0001-dns-topology.md, a resolver decision record, an isolated tests/integration/dns fixture and a reproducible test transcript with synthetic names and addresses. Use a disposable lab, keeping the live VPS out of CI. Evaluate Windows support, license, DNS over TCP and UDP, client identity preservation, policy reload, caching and failure recovery. Record an ADR before adding SQLite or any other dependency.

On 2026-12-11 Bridger on GitHub had no tunnel code. Its `develop` branch (c999e00) held documents and tooling only, and the open native foundation PR (539022a) added a placeholder view without a tunnel provider, DNS or route code. Nothing imports DNS or routes from a profile yet. Recheck the client before relying on profile import. Prove the lab with a controlled WireGuard client if Bridger is pending. Keep the two-device acceptance items open until tested on actual Mac and iPhone clients with separate peer addresses. Never copy a live profile or key into the repository. Test DNS selection, routes to the resolver, A and AAAA, reconnect and rollback. Browser encrypted DNS and cached answers can bypass domain decisions.

The [DNS fixture](../tests/integration/dns/README.md) gives the commands for the resolver host, `run.py serve --listen 192.168.137.1 --port 53 --allow 192.168.137.0/24`, and for a peer, `run.py probe --target 192.168.137.1:53`. It needs Unbound, Python and `openssl` on `PATH` on the host; neither `unbound-control-setup` script is used. Neither command has run on the host or through the tunnel. Before that session, `python tests/integration/dns/host_baseline.py > baseline.md` records the host rows ADR 0001 marks unverified. It only reads, and its output stays outside Git. CI runs the lab on GitHub's Ubuntu and Windows runners; see the [lab README](../tests/integration/dns/README.md) for what that showed about Unbound 1.26.3 on Windows. The loopback run already changed the resolver record: each policy rule needs two RPZ records, and Gatekeeper has to run `unbound-checkconf` on a candidate before every reload.

## Pilot and recovery

Obtain explicit rollout approval before touching the live network. Record the original client DNS and route settings outside Git. Start with one opt-in client. Verify VPN handshake, allowed and blocked synthetic lookups, authenticated admin access, and Guardian health. On failure restore the previous client DNS and routes first, reconnect, verify baseline resolution, then stop Gatekeeper and remove only its own firewall rules. Recheck Guardian and VPN health. Postpone release until the rollback rehearsal passes.

Guardian reference material is optional for orientation. See guardian-server/CLAUDE.md, its .github/workflows and docs/vps-setup.md, guardian-core/tooling/github and bridger/docs/superpowers. Apply this repository's private settings and service names.

## GK-3 progress

The domain policy engine and its store exist in src/policy with 25 passing unit tests, including the atomic file activation with rollback and the RPZ renderer in the record format the DNS lab verified. [ADR 0003](adr/0003-test-framework.md) and [ADR 0004](adr/0004-json-library.md) propose GoogleTest and nlohmann_json through the same FetchContent pins Guardian uses.

Since 2026-12-12 the resolver side of activation is built and tested in the lab: `src/resolver_activation` validates candidates with `unbound-checkconf` under the strict rule the Windows 1.26.3 run taught (exit 0 counts for nothing while it prints an error or warning), renames them into place, reloads, waits for the control channel and confirms the policy in force with a DNS probe that tells a policy NXDOMAIN from an upstream SERVFAIL. `src/resolver_manager` restarts a dead resolver with its last known-good zone files before every activation. The `gatekeeper resolver start|stop|status|activate` commands drive it from the CLI, and the DNS lab exercises the whole sequence end to end on Ubuntu, Windows and macOS; see the [lab README](../tests/integration/dns/README.md). Still open for the pilot: run this on the host, as a service, behind the tunnel, and confirm the ADR 0002 verification list there.

GK-4 store and lifecycle, 2026-12-12: SQLite ([ADR 0005](adr/0005-sqlite-persistence.md), the amalgamation pinned by hash through FetchContent) holds versioned policies and per-day aggregate counters with retention; migrations are forward-only and transactional. `GatekeeperServer` recovers the last good policy from the database on boot, applies source changes atomically (activate on the resolver first, persist only on acceptance), samples counters from `unbound-control stats_noreset` ([ADR 0006](adr/0006-aggregate-counters.md); the lab transcripts record the RPZ counter names per resolver version) and shuts down without taking DNS away. The daemon loop is `gatekeeper serve --config SERVICE.json`. The web panel, per-peer policies and log privacy remain open in GK-4. Since the same day: an append-only audit trail ([`src/audit_log`](../src/audit_log.hpp)) records the service's decisions with no free-form field a query name could slip into, and [ADR 0007](adr/0007-web-panel-and-peer-policies.md) recorded the panel design; the owner accepted it on 2026-12-27 and the panel is built: HTTPS with a first-run self-signed certificate, a bounded HTTP/1.1 subset, one session with CSRF, the operator password as PBKDF2 in schema version two, and the routes status, policy, counters and audit. An operator edit goes through the service's validated activation path; a first run prints the generated operator password to the service's stderr once. Per-peer policies use server-level RPZ tags under ADR 0008. Verify the two-peer lab before deployment. Since 2026-12-27 `prune_counters` takes the day it counts back from (empty means now), so the retention test reads no clock; the clock-bound test had failed CI since 2026-12-20, hidden by the Actions billing block.


GK-4 per-peer policies, 2026-12-27: the resolver is the enforcement point ([ADR 0007](adr/0007-web-panel-and-peer-policies.md), point 5). The service reads an optional `peersSourcePath` (a JSON array of `{"address", "policy"}` objects, `policy` being a policy document or `"active"` for the resolver's own policy) and activates every peer's RPZ pair through the same validated path as the resolver's own pair: render, `unbound-checkconf` under the exit-0-and-no-reports rule, rename, reload, confirm, roll back. The template needs two placeholders, `{{peer_access}}` in its server section and `{{peer_views}}` after it; with peers enrolled the service installs the rendered resolver config (one view per peer, `access-control-view` per address, `0.0.0.0/0` and `::/0` for a default view with empty zones), and takes the views out again when the last peer leaves. Two facts observed on Unbound 1.22.0 shape this and are pinned by tests: a view reads the resolver's own `rpz` sections on top of its own, so the resolver's pair stays empty while peers are enrolled; and a view inherits `local-zone` from the server section. An address that belongs to no enrolled peer resolves freely - the pilot's fail-open rule. Not settled: whether views share one message cache. The first lab runs with two peers failed, and the cause was the check itself - it waited for an answer the lab's starting zones already gave, so it ran before the service had installed the views. The check now waits for the service to report its first activation done and flushes each name before a cross-peer query; whether a cached answer can cross views is an open question for the owner, to be settled by a check of its own. The peers and the policy versions they reference live in the store (schema version 3: the peers table, then the panel's credential migration); a boot recovers them from the database when the source is unreadable and keeps the last good set when it is invalid. With views the behaviour probe is skipped: it has no source address inside the tunnel, so the confirmation is the control channel alone. The lab check with two peer source addresses runs where loopback offers more than 127.0.0.1 (the Linux CI runners) and skips naming the platform elsewhere; macOS was verified by hand with one peer on 127.0.0.1. `config.example.json` is now in the shape `gatekeeper serve --config` reads and parses (it had a stray `\n` and a nested `service` object). Still open for the pilot: the WireGuard side of the isolation tests (expired mappings, forged source addresses), a per-peer probe from the peer itself, and the panel's UI for the peers source.

## GK-5 readiness

The rehearsal material is ready on paper: [docs/runbooks/pilot.md](runbooks/pilot.md) (install, first run, per-client verification, rollback, uninstall, the observed limits) and [docs/runbooks/release.md](runbooks/release.md) (semver on main, the release PR rules, artifact naming and hashing, the rollback shape). Both wait on the host rows of ADR 0001 and the owner's rollout approval; the deploy workflow is intentionally absent until credentials have a design.
