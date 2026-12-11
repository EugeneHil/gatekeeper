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

Pilot addresses are the approved private baseline. Examples and unverified
values use the documentation ranges of RFC 5737 and the reserved names of
RFC 6761. The public VPN endpoint, real domain names, profiles and keys never
enter this document.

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
| Admin listener | HTTPS on 192.168.137.1 TCP 9444 | Approved. Exclusive bind succeeded and was released. |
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

Authorized admin peer  -->  HTTPS 192.168.137.1 TCP 9444  -->  GatekeeperServer
Outside the VPN, 203.0.113.10  -->  no answer on ports 53 and 9444
```

- Gatekeeper owns DNS only on 192.168.137.1, UDP and TCP 53, on wg-server.
  It never binds a wildcard address and never changes host DNS settings.
- Enrolled peers send their DNS to 192.168.137.1 through the tunnel. One
  opt-in profile starts the pilot.
- Inbound DNS is restricted to enrolled VPN peers. HTTPS on TCP 9444 is
  restricted to authorized admin peers. Both must reject outside the VPN.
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
| Other VPN peer | Refused until per-peer policies exist |
| Outside the VPN | No answer |

## Unverified items

| Question | How to confirm |
| --- | --- |
| Host edition, build and WireGuard implementation, including its service start type | Record on the host |
| Existing resolver on the host and the owner of TCP 9443 | List listeners and services on the host |
| Device behind 192.168.137.2 and the routes Bridger installs | Inspect the opt-in Mac and iPhone |
| Client IPv6 path that could bypass the tunnel | Observe DNS traffic on both clients |
| Ports 53 and 9444 still free on 192.168.137.1 | Repeat the exclusive bind before installation |

Known limits: DNS queries show lookups, not page visits. Browser encrypted DNS
and cached answers can bypass domain decisions. Full URL filtering, HTTPS
inspection and file scanning need separate designs.

## Consequences

- Ports 53 and 9444 on 192.168.137.1 are reserved for Gatekeeper.
- Bindings were observed once. The pilot cannot start until the unverified
  items are confirmed.
- The lab must prove rejection from outside the VPN on UDP and TCP before any
  client enrolls.
- Rollback restores the previous client DNS and routes first, then stops
  Gatekeeper and removes only its own firewall rules.
