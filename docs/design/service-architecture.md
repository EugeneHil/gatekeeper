# Gatekeeper service architecture

One page that says what the service is, how its pieces fit, and where each
piece stands. Every statement consolidates an approved record - the
[implementation plan](../superpowers/plans/2026-12-11-gatekeeper.md), the
[ADRs](../adr/) and the [handoff](../HANDOFF.md); nothing here is new design.

## Purpose and non-goals

Gatekeeper gives enrolled Bridger devices predictable **domain filtering**
over the existing WireGuard tunnel, with immediate rollback to the previous
DNS configuration. Unbound answers the DNS protocol; Gatekeeper owns policy
and decisions. DNS queries indicate lookups, not page visits.

Out of scope by the approved design: full URL filtering, HTTPS inspection,
file scanning - each would need its own record. Gatekeeper is not on the DNS
data path; it never proxies a query itself.

## Topology

| Piece | Decision |
| --- | --- |
| Host | One Windows VPS shared with Guardian Server and WireGuard; rows still to be verified on the host (ADR 0001) |
| Tunnel | `wg-server`, 192.168.137.1/24, IPv4 NAT for 192.168.137.0/24, forwarding on for IPv4 only |
| Gatekeeper | 192.168.137.1 on the tunnel: DNS on UDP+TCP 53 for VPN peers only, panel on TCP 9444 |
| Admin | HTTPS on 192.168.137.1:9444, exclusive exact-address bind, never a wildcard; TCP 9443 is occupied |
| Guardian | Unchanged: existing process on 0.0.0.0:8443, its firewall rules preserved |
| Upstream | Host resolver candidates 8.8.8.8, 8.8.4.4, 1.1.1.1; never forward back to Gatekeeper |

```mermaid
flowchart LR
    subgraph VPS["Windows VPS (pilot host)"]
        WG["WireGuard wg-server\n192.168.137.1/24"] --- GK
        subgraph GK["GatekeeperServer (gatekeeper serve)"]
            SVR["GatekeeperServer\nlifecycle, poll loop"]
            POL["Policy engine\nsrc/policy"]
            STORE[("SQLite store\nsrc/store")]
            ACT["Resolver activation\nsrc/resolver_activation"]
            MGR["Resolver manager\nsrc/resolver_manager"]
            REN["RPZ renderer\nsrc/rpz_render"]
            PANEL["Panel server\nsrc/panel_*"]
            AUD["Audit log\nsrc/audit_log"]
            STAT["Stats sampler\nsrc/stats_sampler"]
        end
        UB["Unbound 1.26.3\nDNS 53 UDP+TCP, RPZ"]
        GUARD["Guardian Server\nTCP 8443 (untouched)"]
    end
    PEER["Bridger peer\n192.168.137.2"] -- "queries" --> UB
    PEER -- "HTTPS 9444" --> PANEL
    SVR --- POL
    SVR --- STORE
    SVR --- PANEL
    SVR -- "tick" --> STAT
    POL -- "rules" --> REN -- "zone files" --> ACT
    ACT -- "checkconf, rename,\nreload, probe" --> MGR --> UB
    STAT -- "stats_noreset" --> UB
    SVR --- AUD
```

## The activation flow (every policy change, boot included)

1. **Render** - `src/rpz_render` writes the candidate zone pair: a bare and a
   wildcard RPZ record per rule, exceptions and blocks.
2. **Validate** - `src/resolver_activation` runs `unbound-checkconf` under the
   strict rule the Windows 1.26.3 run taught: exit 0 counts for nothing while
   it prints an error or a warning.
3. **Rename** - candidates move into place atomically.
4. **Reload** - `unbound-control reload`; the resolver manager restarts a dead
   resolver with its last known-good files before anything is attempted.
5. **Confirm** - a DNS probe tells a policy NXDOMAIN from an upstream
   SERVFAIL, over UDP and confirmed over TCP.
6. **Roll back** - any failure puts the previous zone files and config back and
   reloads them. Persistence happens only after the resolver accepted.

Resolver first, store second: a refused update never becomes the version a
restart would boot.

## Policy request path

Every query is answered by Unbound alone; Gatekeeper sets the rules that make
the answers. The global zones stay empty while peer policies are active. Per-peer policies follow
[ADR 0008](../adr/0008-unbound-views-and-per-client-rpz.md): server-level RPZ
zones scoped by `tags:`, one `access-control-tag` line per enrolled address -
RPZ inside Unbound views applies to every client and cannot isolate. An
address that belongs to no enrolled peer resolves freely (the
pilot's fail-open rule). WireGuard's cryptokey routing remains the identity
boundary; the resolver only sees source addresses.

## The panel

[ADR 0007](../adr/0007-web-panel-and-peer-policies.md), accepted 2026-12-27:
self-hosted HTTPS on 9444 (OpenSSL 3, first-run self-signed certificate), a
bounded HTTP/1.1 subset, one session with CSRF, the operator password as
PBKDF2-HMAC-SHA256 in the store's schema version two. Routes: `status`,
`policy`, `peers` (list, enrol, withdraw - present only while the service
config carries a peers source), `counters`, `audit`, plus `login`, `logout`
and `password`. Five failed logins lock a source for 15 minutes.
A password change ends the session. A policy or peers edit goes through the
service's validated activation path. The first run prints the
generated operator password to the service's stderr once.

## Stack and dependencies

C++17, CMake, vcpkg (manifest deliberately empty), GoogleTest and
nlohmann_json and the SQLite amalgamation through pinned FetchContent
([ADR 0003](../adr/0003-test-framework.md),
[ADR 0004](../adr/0004-json-library.md), [ADR 0005](../adr/0005-sqlite-persistence.md)),
OpenSSL 3 ([ADR 0007](../adr/0007-web-panel-and-peer-policies.md)),
Unbound as the resolver ([ADR 0002](../adr/0002-resolver-selection.md)).
Counters come from `unbound-control stats_noreset`
([ADR 0006](../adr/0006-aggregate-counters.md)).

## Status per component

| Component | State |
| --- | --- |
| Policy engine, RPZ renderer | Built, 25+ unit tests, verified in the lab on 1.22.0/1.24.2/1.26.3 |
| Resolver activation, manager, CLI | Built, lab-verified end to end on all three resolver versions |
| Store (policies, counters, peers), migrations | Built; forward-only, transactional |
| GatekeeperServer lifecycle | Built; failure paths pinned in [PR #17](https://github.com/EugeneHil/gatekeeper/pull/17) |
| Web panel | Merged from [PR #12](https://github.com/EugeneHil/gatekeeper/pull/12); login throttling and password changes merged in [PR #24](https://github.com/EugeneHil/gatekeeper/pull/24) |
| Audit trail | Built; named fields only. [PR #22](https://github.com/EugeneHil/gatekeeper/pull/22) tests log privacy in the DNS lab. |
| Per-peer policies | Server-level RPZ tags in [PR #13](https://github.com/EugeneHil/gatekeeper/pull/13). The DNS lab tests isolation and withdrawal. |
| Pilot on the host | Not started; runbooks ready on paper, ADR 0001 host rows unverified |
| Deploy workflow (GK-5) | Manual artifact build and SHA-256 checksums in [PR #21](https://github.com/EugeneHil/gatekeeper/pull/21). Host staging remains manual. |

## Open questions

- ADR 0001: the host rows (interfaces, ports, forwarding) unverified on the
  pilot host.
- ADRs 0003-0006: Proposed, awaiting the owner's acceptance; ADR 0008 accepted
  for per-peer RPZ tags.
- Windows counters: the service stores no samples with Unbound 1.26.3.
  The batch test in [PR #23](https://github.com/EugeneHil/gatekeeper/pull/23) skips this case.
- The pilot rehearsal runs on the live host with the owner, never unattended.
