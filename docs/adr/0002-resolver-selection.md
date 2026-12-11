# ADR 0002: Resolver for the Gatekeeper DNS pilot

## Status

Proposed (2026-12-11). Accept it only after the verification list passes in
the lab. Facts below were read from the listed sources on 2026-12-11. Anything
the sources do not state is marked unverified.

## Context

The approved scope keeps the existing tunnel and uses a mature resolver for
DNS protocol handling. Gatekeeper manages policy and decisions. The resolver
must meet all of these requirements.

| # | Requirement | Source |
| --- | --- | --- |
| R1 | Runs on the Windows host as a maintained service | [ADR 0001](0001-dns-topology.md) |
| R2 | Answers NXDOMAIN for a blocked name and its children, honors allow exceptions, most specific rule wins | Plan GK-3 |
| R3 | Sees the real client address, for later per-peer policies | Plan GK-4 |
| R4 | Lets Gatekeeper own the policy: validate, activate atomically, roll back, retain the last valid policy | Plan GK-3, handoff |
| R5 | Writes no raw query or client address to default logs | Plan GK-4 |
| R6 | Serves UDP and TCP, caches, reports an upstream failure as SERVFAIL and recovers | Handoff, plan GK-3 |
| R7 | License permits use beside the C++17, CMake and vcpkg stack without affecting Gatekeeper sources | AGENTS.md |

## Candidates

Versions are the latest releases on 2026-12-11.

| Candidate | Version | License | Windows distribution | Policy channel |
| --- | --- | --- | --- | --- |
| Unbound | 1.26.3 | BSD-3-Clause | Official 64-bit installer and zip | RPZ zone file |
| CoreDNS | 1.15.0 | Apache-2.0 | `windows_amd64` zip and tgz | Zone files and a plugin chain |
| Technitium DNS Server | 15.6.2 | GPL-3.0 | Setup installer on .NET 10 | Web console and API |
| blocky | 0.38.0 | Apache-2.0 | `Windows_x86_64` zip | YAML configuration |
| AdGuard Home | 1.0.2 | GPL-3.0 | `windows_amd64` zip | Not evaluated |

## Comparison

Documented facts only. Each one still has to be confirmed on the host.

| # | Unbound | CoreDNS | Technitium DNS Server | blocky |
| --- | --- | --- | --- | --- |
| R1 | Service install and remove tools ship in the source tree | Plain executable, needs a service host | Installer | Plain executable, needs a service host |
| R2 | RPZ: `CNAME .` answers NXDOMAIN, `CNAME rpz-passthru.` lets the query continue | Name missing from a served zone; reply unverified | Block lists; reply type unverified | `nxDomain` block type |
| R3 | RPZ client-IP trigger, `view` sections selected by `access-control-view`, `tags` | `view` and `acl` plugins | Per-client block lists need the Advanced Blocking app, configured in JSON | Allow and deny lists per client group |
| R4 | Zone file on disk. `unbound-control reload` reads the config fresh, RPZ zones included | Zone files, rescanned every minute by default, on SOA serial change or mtime | State inside the resolver, changed through its API | YAML file; reload path unverified |
| R5 | `log-queries`, `log-replies` and `rpz-log` default to no | Logging is the opt-in `log` plugin | Built-in query logging; default unverified | Unverified |
| R6 | UDP and TCP on by default. `reload` flushes the cache | `cache` plugin | Unverified | Unverified |
| R7 | Permissive | Permissive | Copyleft, workable only as a separate process | Permissive |

## Decision

Use Unbound in forwarding mode as the pilot resolver. It is the only new host
dependency and stays a separate process, so nothing enters the vcpkg
manifest.

- Bind to 192.168.137.1 only, allow 192.168.137.0/24 and refuse all other
  clients.
- Gatekeeper writes the policy as RPZ zone files. Two `rpz:` sections load
  them, exceptions first: Unbound applies sections in order and a PASSTHRU
  match ends the lookup, so an exception must be able to win.
- Gatekeeper validates a candidate policy, writes each file under a temporary
  name, renames it into place and runs `unbound-control reload`. On any
  error it restores the previous files and reloads again.
- Keep `log-queries`, `log-replies` and `rpz-log` at no. Aggregate counters
  stay in Gatekeeper.

Untested sketch of the two policy records:

```
safe.example.test.exceptions.rpz.gatekeeper.test.  CNAME  rpz-passthru.
example.test.blocks.rpz.gatekeeper.test.           CNAME  .
```

Rejected:

- BIND 9 (MPL-2.0): ISC lists Windows Server of any version as unsupported
  for the 9.18 and 9.20 branches.
- CoreDNS: the fallback. Policy is plain zone files, the plugin list has no
  RPZ, and zone files are rescanned on an interval of one minute by default,
  which makes prompt and observable activation harder. It also needs a
  service host.
- Technitium DNS Server: policy is changed through its API and kept inside
  the resolver, so Gatekeeper cannot own one policy file to roll back. The
  copyleft license is workable only because it is a separate process.
- blocky: the second fallback. Permissive, with per-client groups, but its
  policy is YAML and its reload path on Windows is unverified.
- AdGuard Home: GPL-3.0 end-user product for network-wide ad blocking. Not
  evaluated further; blocky was preferred for a first look because of its
  permissive license.

## Verification before acceptance

1. The service starts after boot and after wg-server appears. When the
   interface is absent it fails closed and never binds a wildcard address.
2. A peer at 192.168.137.2 receives answers on UDP and TCP 53. A probe from
   outside the VPN, 203.0.113.10, receives nothing.
3. `example.test` and a child of it answer NXDOMAIN. `safe.example.test` and
   `otherexample.test` are forwarded. A and AAAA both behave this way against
   controlled upstream records.
4. An upstream outage answers SERVFAIL and recovery needs no restart.
5. A policy file rename followed by `unbound-control reload` takes effect,
   removes a cached allowed answer once blocked, and a malformed file is
   rejected with the previous policy still active and the failure visible to
   Gatekeeper.
6. Default logs contain no query names or client addresses during the run.
7. Record the installed version, the verified installer signature, the
   configuration and a DNSSEC validation choice in the lab fixture.

## Consequences

- Unbound becomes a second service on the host, beside GatekeeperServer.
  Its installer must be verified before installation.
- `src/policy` outputs RPZ records, which keeps the policy engine independent
  of Unbound internals and leaves CoreDNS zone files as a possible later
  format.
- `unbound-control reload` flushes the cache on every activation. The cache
  is cold after each policy change, which is acceptable for a one-device
  pilot.
- The control channel needs its own TLS setup on the host. Verify it in the
  lab and keep it on the loopback interface.
- If Unbound fails verification, supersede this record with CoreDNS or blocky.

## Sources

- Unbound download page, Windows section: https://nlnetlabs.nl/projects/unbound/download/
- `unbound.conf(5)`, `rpz:` section, `view:` and logging options: https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html
- `unbound-control(8)`, `reload` and `fast_reload`: https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-control.html
- Unbound Windows service sources: https://github.com/NLnetLabs/unbound/tree/master/winrc
- CoreDNS release assets: https://github.com/coredns/coredns/releases/tag/v1.15.0
- CoreDNS plugin list: https://coredns.io/plugins/
- CoreDNS `file` plugin: https://coredns.io/plugins/file/
- Technitium DNS Server: https://technitium.com/dns/
- Technitium per-client block lists, issue 1495: https://github.com/TechnitiumSoftware/DnsServer/issues/1495
- blocky release assets and configuration: https://github.com/0xERR0R/blocky
- AdGuard Home release assets: https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.2
- ISC, BIND 9 supported platforms: https://kb.isc.org/docs/supported-platforms
