# ADR 0001: DNS topology for the pilot

## Status

Proposed (2026-12-11). Observations date from 2026-12-11. Each row marked
unverified must be confirmed on the host before the lab starts.

## Context

The approved first milestone filters DNS for enrolled Bridger devices on the
WireGuard network. Gatekeeper runs as a separate Windows service beside
Guardian Server and WireGuard, with its own config, database, logs and
rollback. Every approved value below comes from the
[handoff](../HANDOFF.md).

The plan asks to use synthetic addresses. The owner read that rule on
2026-12-11 as covering examples and probes: the pilot addresses keep the
approved private baseline, while examples, unverified values and probes use
the documentation ranges of RFC 5737 and the reserved names of RFC 6761. The
public VPN endpoint, real domain names, profiles and keys never enter this
document.

## Topology

| Item | Value | Status |
| --- | --- | --- |
| Host | Windows VPS shared with Guardian Server and WireGuard | Approved. Edition, build and WireGuard implementation unverified. |
| Existing resolver | Unknown | Unverified. Confirm which service, if any, answers DNS on the host. It stays unchanged. |
| VPN interface | wg-server, 192.168.137.1/24 | Observed |
| NAT and forwarding | IPv4 NAT for 192.168.137.0/24 active, IPv4 forwarding enabled, IPv6 forwarding disabled | Observed |
| Peer addressing | One observed server-side allowed address, 192.168.137.2/32 | Observed. Device identity unverified. |
| Client routes | Unknown | Unverified. Confirm that Bridger routes 192.168.137.1 through the tunnel. |
| DNS listener | 192.168.137.1 on UDP and TCP 53 | Approved. Both observed free. |
| Admin listener | HTTPS on 192.168.137.1 TCP 9445 | Approved. Herald occupies TCP 9444 on all IPv4 interfaces. The exclusive bind on TCP 9445 succeeded and was released. |
| Occupied port | TCP 9443 | Observed occupied. Owner unverified. |
| Guardian | 0.0.0.0 TCP 8443 | Observed. Preserve its firewall rules. |
| Upstream candidates | 8.8.8.8, 8.8.4.4, 1.1.1.1 | Approved as candidates. The lab measures and chooses. |

## Decision

```
Enrolled peer, 192.168.137.2 in the observed setup
   |  WireGuard tunnel over wg-server
   v
192.168.137.1 UDP and TCP 53  -->  blocked name: NXDOMAIN
   |                               allowed name: forwarded
   v
One upstream candidate over the host uplink

Authorized admin peer  -->  HTTPS 192.168.137.1 TCP 9445  -->  GatekeeperServer
Outside the VPN, 203.0.113.10  -->  no answer on ports 53 and 9445
```

- Gatekeeper owns DNS only on 192.168.137.1, UDP and TCP 53, on wg-server.
  It never binds a wildcard address and never changes host DNS settings.
- Enrolled peers send their DNS to 192.168.137.1 through the tunnel. One
  opt-in profile starts the pilot.
- Inbound DNS is restricted to the VPN range, 192.168.137.0/24. Until
  per-peer policies exist, Gatekeeper cannot tell an enrolled peer from
  another peer in that range. HTTPS on TCP 9445 is restricted to
  authorized admin peers. Both must reject outside the VPN.
- Upstream forwarding never targets Gatekeeper itself, which would loop.
- If the VPN interface is absent, the listener waits or fails closed.
- A blocked name answers NXDOMAIN. An upstream failure answers SERVFAIL.
  The two must never be confused.
- The host forwards no IPv6. AAAA queries still travel to the upstream over
  the IPv4 uplink and no IPv6 listener is opened.

| Query | Result |
| --- | --- |
| Enrolled peer, allowed name | Upstream answer |
| Enrolled peer, blocked name | NXDOMAIN |
| Enrolled peer, upstream failure | SERVFAIL |
| Other peer inside 192.168.137.0/24 | Answered like an enrolled peer until per-peer policies exist, plan GK-4 |
| Outside the VPN | No answer |

## Unverified items

| Question | How to confirm |
| --- | --- |
| Host edition, build and WireGuard implementation, including its service start type | Record on the host |
| Existing resolver on the host and the owner of TCP 9443 | List listeners and services on the host |
| Device behind 192.168.137.2 and the routes Bridger installs | Inspect the opt-in Mac and iPhone |
| Client IPv6 path that could bypass the tunnel | Observe DNS traffic on both clients |
| Ports 53 and 9445 still free on 192.168.137.1 | Repeat the exclusive bind before installation |

The three host rows have a collector: `python tests/integration/dns/host_baseline.py`
prints them in one run of read-only PowerShell queries, and nothing on the host changes.
It reads no command line, no WireGuard profile and no key. Its output stays outside Git;
this record takes synthetic values only.

Bridger cannot answer the two client rows yet. On 2026-12-11 its `develop`
branch (c999e00) held no client code, and the open native foundation PR
(539022a) added a placeholder view without a tunnel provider, DNS or route
code. Nothing imports DNS or routes from a profile so far.

Local evidence, 2026-12-11: on loopback with Unbound 1.22.0 the resolver
bound only its configured address, and one configured with an address the
host did not have exited with `can't bind socket` instead of listening
elsewhere. Blocked names answered NXDOMAIN over UDP and TCP while an upstream
outage answered SERVFAIL. See [the lab
transcript](../../tests/integration/dns/transcripts/2026-12-11-macos-unbound-1.22.0-loopback.md).
That run was not on Windows and not behind a tunnel, so it closes none of the
rows above. The same lab passed its 25 checks on loopback in CI on Windows
Server 2025 with Unbound 1.26.3, the pilot resolver version, started as a
console process: it reported `could not open ports` and exited, and nothing
answered. See [the Windows
transcript](../../tests/integration/dns/transcripts/2026-12-11-windows-server-2025-unbound-1.26.3-loopback.md).
That was not the pilot host, not a service and behind no tunnel, so it closes
none of the rows above either.

Known limits: DNS queries show lookups, not page visits. Browser encrypted DNS
and cached answers can bypass domain decisions. Full URL filtering, HTTPS
inspection and file scanning need separate designs.

## Consequences

- Ports 53 and 9445 on 192.168.137.1 are reserved for Gatekeeper.
- Bindings were observed once. The pilot cannot start until the unverified
  items are confirmed.
- The lab must prove rejection from outside the VPN on UDP and TCP before any
  client enrolls.
- Rollback restores the previous client DNS and routes first, then stops
  Gatekeeper and removes only its own firewall rules.
