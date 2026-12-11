# DNS lab transcript

Loopback on one host. This is not Windows, not a WireGuard tunnel and not the pilot resolver version unless the environment says so.

25 of 25 checks passed. One host, loopback addresses, synthetic names and documentation addresses only.

## Environment

| Item | Value |
| --- | --- |
| Resolver | Unbound 1.22.0 from /opt/homebrew/sbin |
| Controlled upstream | Unbound 1.22.0 on 127.0.0.1 port 5301, authoritative for test. |
| Listener | 127.0.0.1 port 5302, UDP and TCP; allowed clients 127.0.0.0/8 |
| Control channel | 127.0.0.1 port 8953 |
| Host | macOS-27.0-arm64-arm-64bit-Mach-O, arm64 |
| Python | 3.15.0 |
| Run at | 2026-12-11 22:56 +03 |

## Checks

Each check states what the design relies on and what this build did.

| # | Check | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| L1 | Private resolution probe fails before the resolver starts | no answer | no answer: Connection refused | PASS |
| L2 | Listener fails closed when its address is absent | unbound exits, no answer on port 5303 | absent.conf exited with code 1: error: can't bind socket: Can't assign requested address for 192.0.2.1 port 5303 fatal error: could not open ports; 127.0.0.1 UDP: no answer: Connection refused; 127.0.0.1 TCP: no answer: Connection refused; ::1 UDP: no answer: Connection refused; ::1 TCP: no answer: Connection refused | PASS |
| L3 | Resolver listens on its configured address only | no answer on ::1, no wildcard socket | ::1 UDP: no answer: Connection refused; ::1 TCP: no answer: Connection refused; resolver sockets: TCP 127.0.0.1:5302, TCP 127.0.0.1:8953, UDP 127.0.0.1:5302 | PASS |
| L4 | Allowed name is forwarded over UDP and TCP | NOERROR with the upstream address | otherexample.test A UDP: NOERROR A=198.51.100.30; otherexample.test A TCP: NOERROR A=198.51.100.30; otherexample.test AAAA UDP: NOERROR AAAA=2001:db8:1::30; otherexample.test AAAA TCP: NOERROR AAAA=2001:db8:1::30 | PASS |
| L5 | Blocked name answers NXDOMAIN over UDP and TCP | NXDOMAIN | example.test A UDP: NXDOMAIN, no answer records; example.test A TCP: NXDOMAIN, no answer records; example.test AAAA UDP: NXDOMAIN, no answer records; example.test AAAA TCP: NXDOMAIN, no answer records; EXAMPLE.test A UDP: NXDOMAIN, no answer records; EXAMPLE.test A TCP: NXDOMAIN, no answer records | PASS |
| L6 | Children of a blocked name answer NXDOMAIN over UDP and TCP | NXDOMAIN | www.example.test A UDP: NXDOMAIN, no answer records; www.example.test A TCP: NXDOMAIN, no answer records; deep.www.example.test A UDP: NXDOMAIN, no answer records; deep.www.example.test A TCP: NXDOMAIN, no answer records | PASS |
| L7 | Exception and its children are forwarded over UDP and TCP | NOERROR with the upstream address | safe.example.test A UDP: NOERROR A=192.0.2.20; safe.example.test A TCP: NOERROR A=192.0.2.20; safe.example.test AAAA UDP: NOERROR AAAA=2001:db8::20; safe.example.test AAAA TCP: NOERROR AAAA=2001:db8::20; a.safe.example.test A UDP: NOERROR A=192.0.2.21; a.safe.example.test A TCP: NOERROR A=192.0.2.21 | PASS |
| L8 | A name missing upstream keeps the upstream NXDOMAIN | NXDOMAIN with SOA | NXDOMAIN, no answer records, test. SOA in authority | PASS |
| L9 | Blocked names never reach the upstream | 0 queries for blocked names, 1 or more for forwarded names | example.test 0, www.example.test 0, deep.www.example.test 0, otherexample.test 2, safe.example.test 1, a.safe.example.test 1 | PASS |
| L10 | A repeated query is answered from the cache | no new upstream query | NOERROR A=198.51.100.30; upstream queries for otherexample.test A: 2 before, 2 after | PASS |
| L11 | A validated policy update is activated | accepted | unbound-checkconf exit 0, files renamed, unbound-control reload exit 0 | PASS |
| L12 | The update blocks a name it just allowed | NXDOMAIN over UDP and TCP | later.test A UDP: NXDOMAIN, no answer records; later.test A TCP: NXDOMAIN, no answer records | PASS |
| L13 | The update removes the answer cached before it | no new upstream query for the blocked name | upstream queries for later.test A: 1 before the update, 1 after | PASS |
| L14 | Reload flushes the cache | the next query for an allowed name reaches the upstream again | upstream queries for otherexample.test A: 2 before the update, 3 after | PASS |
| L15 | Rollback restores the previous policy | NOERROR 192.0.2.40 | later.test A UDP: NOERROR A=192.0.2.40 (unbound-checkconf exit 0, files renamed, unbound-control reload exit 0) | PASS |
| L16 | A rule without its wildcard record leaves the children unblocked | the name NXDOMAIN, the child forwarded | example.test A UDP: NXDOMAIN, no answer records; www.example.test A UDP: NOERROR A=192.0.2.11; activation accepted | PASS |
| L17 | A trigger outside its RPZ zone never blocks | the name and its child answered upstream, the policy in force intact | example.test A UDP: NXDOMAIN, no answer records; outside.test A UDP: NXDOMAIN, no answer records, test. SOA in authority; sub.outside.test A UDP: NXDOMAIN, no answer records, test. SOA in authority | PASS |
| L18 | The exceptions zone wins over a more specific block | forwarded | bad.othertest.test A UDP: NOERROR A=192.0.2.62; bad.othertest.test A TCP: NOERROR A=192.0.2.62 (unbound-checkconf exit 0, files renamed, unbound-control reload exit 0) | PASS |
| L19 | Validation rejects a malformed policy file | rejected | unbound-checkconf exit 1: error: parse error policy/blocks.rpz.tmp 12:10: Syntax error, could not parse the RR's type error: error parsing zonefile policy/blocks.rpz.tmp for blocks.rpz.gatekeeper.test. fatal error: Could not setup authority zones | PASS |
| L20 | Validation rejects a missing policy file | rejected | unbound-checkconf exit 1: error: cannot open zonefile policy/blocks.rpz.missing for blocks.rpz.gatekeeper.test.: No such file or directory fatal error: Could not setup authority zones | PASS |
| L21 | Nothing changes while validation fails | rejected, previous policy still active | later.test A UDP: NOERROR A=192.0.2.40; example.test A UDP: NXDOMAIN, no answer records; bad.othertest.test A UDP: NOERROR A=192.0.2.62; activation rejected | PASS |
| L22 | An upstream outage answers SERVFAIL | SERVFAIL | SERVFAIL, no answer records | PASS |
| L23 | Blocked names still answer NXDOMAIN during the outage | NXDOMAIN | example.test A UDP: NXDOMAIN, no answer records; www.example.test A UDP: NXDOMAIN, no answer records | PASS |
| L24 | Recovery needs no restart | NOERROR 192.0.2.50 within 30 s | NOERROR A=192.0.2.50 | PASS |
| L25 | Default resolver log holds no query names | none of the 12 probe names | 0 of 12 probe names in 53 log lines | PASS |

## Observations

Facts about this Unbound build that the design has to account for. They carry no verdict.

| # | Observation | Value |
| --- | --- | --- |
| O1 | Authority records in a blocked NXDOMAIN and in an upstream NXDOMAIN | 0 and 1. Without an SOA a client has nothing to cache the block by. |
| O2 | A trigger outside its RPZ zone, offered for activation | rejected (unbound-checkconf exit 1: error: rpz: name of record (outside.test.) to insert into RPZ is not a subdomain of the configured name of the RPZ zone (blocks.rpz.gatekeeper.test.) error: policy/blocks.rpz.tmp:10 cannot insert RR of type CNAME error: error parsing zonefile policy/blocks.rpz.tmp for blocks.rpz.gatekeeper.test. fatal error: Could not setup authority zones) |
| O3 | Precedence | The exceptions zone is read before the blocks zone, whatever the specificity. Gatekeeper has to reject an exception that covers a blocked name. |
| O4 | First SERVFAIL after the upstream stops | 1.6 s |
| O5 | Time until forwarded names resolve again after the upstream returns | 6.0 s |
| O6 | Log lines with the address 127.0.0.1 | 0 of 53. On loopback the client address equals the listener address. |
| O7 | Reload of a malformed file that skipped validation | unbound-control reload exit 0 (ok); daemon answers afterwards: no; error: error parsing zonefile policy/blocks.rpz for blocks.rpz.gatekeeper.test.; fatal error: auth_zones could not be setup |
| O8 | A blocked name after that reload | no answer: Connection refused |

## Not shown by this run

- Unbound 1.26.3 as a Windows service: installer integrity against the published checksum or PGP signature, start after boot and after wg-server appears.
- The listener on 192.168.137.1 only, failing closed while wg-server is absent.
- UDP and TCP 53 from the enrolled peer at 192.168.137.2, and no answer from outside the VPN.
- Refusal of a VPN peer that has no policy, seen from that peer.
- A public upstream candidate instead of the loopback one, and the DNSSEC validation choice.
- Bridger on Mac and iPhone: imported DNS and routes, A and AAAA from the device, reconnect and rollback.
