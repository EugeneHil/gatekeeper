# ADR 0002: Resolver for the Gatekeeper DNS pilot

## Status

Proposed (2026-12-11). Accept it only after the verification list passes in
the lab. A loopback run on macOS with Unbound 1.22.0 passed items 3 to 6 of
that list on the same day and corrected the decision in three places. It was
not Windows and not 1.26.3, so the record stays Proposed. Later that day
the same lab passed all 25 checks in CI on loopback on Ubuntu with Unbound
1.24.2 and on Windows Server 2025 with 1.26.3, the pilot resolver version,
started as a console process and not as a service. The
[Windows run](../../tests/integration/dns/transcripts/2026-12-11-windows-server-2025-unbound-1.26.3-loopback.md)
corrected the decision twice more, in the validation bullets below. It was
not the pilot host and behind no tunnel, so the record stays Proposed. Facts
below were read from the listed sources on 2026-12-11. Anything the sources
do not state is marked unverified. Facts marked observed come from those
runs, recorded in
[the lab transcripts](../../tests/integration/dns/README.md#what-the-runs-changed-in-the-design).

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

Documented facts only, with observations from the loopback run on Unbound
1.22.0 marked observed. Each one still has to be confirmed on the host.

| # | Unbound | CoreDNS | Technitium DNS Server | blocky |
| --- | --- | --- | --- | --- |
| R1 | Service install and remove tools ship in the source tree | Plain executable, needs a service host | Installer | Plain executable, needs a service host |
| R2 | RPZ: `CNAME .` answers NXDOMAIN, `CNAME rpz-passthru.` lets the query continue. Observed: a bare trigger matches one name, a wildcard trigger its children. | Name missing from a served zone; reply unverified | Block lists; reply type unverified | `nxDomain` block type |
| R3 | RPZ client-IP trigger, `view` sections selected by `access-control-view`, `tags` | `view` and `acl` plugins | Per-client block lists need the Advanced Blocking app, configured in JSON | Allow and deny lists per client group |
| R4 | Zone file on disk. `unbound-control reload` reads the config fresh, RPZ zones included. Observed: the file is read again at the same SOA serial, `unbound-checkconf` parses it, and a reload that meets an unreadable file stops the resolver. On 1.26.3 for Windows, observed: `unbound-checkconf` exits 0 on a malformed file, and a reload of it keeps the resolver running without the zone. | Zone files, rescanned every minute by default, on SOA serial change or mtime | State inside the resolver, changed through its API | YAML file; reload path unverified |
| R5 | `log-queries`, `log-replies` and `rpz-log` default to no. Observed: no query name reached the default log. | Logging is the opt-in `log` plugin | Built-in query logging; default unverified | Unverified |
| R6 | UDP and TCP on by default. `reload` flushes the cache. Both observed. | `cache` plugin | Unverified | Unverified |
| R7 | Permissive | Permissive | Copyleft, workable only as a separate process | Permissive |

## Decision

Use Unbound in forwarding mode as the pilot resolver. It is the only new host
dependency and stays a separate process, so nothing enters the vcpkg
manifest.

- Bind to 192.168.137.1 only, allow 192.168.137.0/24 and refuse all other
  clients.
- Gatekeeper writes the policy as RPZ zone files. Two `rpz:` sections load
  them, exceptions first. Unbound reads the sections in order and the first
  match decides, so an exception wins over a block whatever its specificity.
  Gatekeeper therefore rejects an exception that covers a blocked name.
- Every rule is two records. A bare trigger matches one name and a wildcard
  trigger its children at any depth. The owner name ends with the RPZ zone
  name, because Unbound refuses a trigger outside its zone.
- Gatekeeper validates a candidate policy with `unbound-checkconf` on a config
  that points at the candidate files, and rejects the candidate when the tool
  exits non-zero or prints any error or warning. Only then does it rename them
  into place, run `unbound-control reload`, confirm that the daemon answers on
  the control channel and confirm that the policy is in force. On any error it
  restores the previous files, and if the daemon is gone it starts the service
  again.
  Implemented on 2026-12-12 in `src/resolver_activation` and
  `src/resolver_manager`, with `checkconf_accepted` applying the strict rule
  above, a rollback that restores both zone files and reloads them, a restart
  of the resolver before every activation when its control channel is deaf,
  and a behaviour probe that asks the resolver for a name the new policy
  blocks and expects NXDOMAIN over UDP, confirmed over TCP, so a policy NXDOMAIN
  is never confused with an upstream SERVFAIL. The DNS lab drives this sequence
  end to end through the `gatekeeper` CLI on every platform it covers
  ([the lab README](../../tests/integration/dns/README.md)). The pilot
  behaviour of the probe name has still to be observed on the host.
- Neither step fails closed on every version. On 1.22.0 a reload that met a
  malformed policy file stopped the resolver while `reload` still answered
  `ok`. On 1.26.3 for Windows, `unbound-checkconf` exited 0 on a malformed and
  on a missing policy file and reported it on standard error, and a reload of
  the malformed file left the resolver running with the blocks out of force:
  the blocked name was forwarded. The exit status of `unbound-checkconf` and
  the survival of the resolver prove nothing there.
- `module-config` includes `respip`. Observed on 1.22.0: without it Unbound
  refuses to start with RPZ.
- Keep `log-queries`, `log-replies` and `rpz-log` at no. Aggregate counters
  stay in Gatekeeper.

The policy records, observed on Unbound 1.22.0:

```
safe.example.test.exceptions.rpz.gatekeeper.test.   CNAME  rpz-passthru.
*.safe.example.test.exceptions.rpz.gatekeeper.test.  CNAME  rpz-passthru.
example.test.blocks.rpz.gatekeeper.test.             CNAME  .
*.example.test.blocks.rpz.gatekeeper.test.           CNAME  .
```

With only the bare block record, `example.test` answered NXDOMAIN while
`www.example.test` was forwarded.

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
7. Record the installed version, the verified installer integrity, the
   configuration and a DNSSEC validation choice in the lab fixture.

Status on 2026-12-11. The loopback run is macOS with Unbound 1.22.0, behind
no tunnel. "All three builds" adds Ubuntu with 1.24.2 and Windows Server
2025 with 1.26.3, each in CI and behind no tunnel.

| Item | Loopback run | Still open in the live lab |
| --- | --- | --- |
| 1 | Partly. On all three builds, the listener exits when its address is absent. | Windows service, boot, wg-server |
| 2 | Partly. On all three builds, UDP and TCP on loopback and no listener on the other loopback address. | Peer at 192.168.137.2, probe from 203.0.113.10 |
| 3 | Passed with the two-record form above, on all three builds. | With a public upstream candidate |
| 4 | Passed on all three builds. SERVFAIL after 1.6 s, recovery without a restart. | Repeat with a public upstream |
| 5 | Passed with validation before the reload on all three builds. Without it, the resolver stops on 1.22.0 and keeps running without the blocks on 1.26.3 for Windows. | That the policy in force is confirmed after each activation |
| 6 | Passed for query names on all three builds. A client address cannot be told from the listener address on loopback. | Repeat with the peer address |
| 7 | Version, configuration and the lab DNSSEC choice are in the fixture. The installer carries no signature. | Installer integrity, service configuration, pilot DNSSEC choice |

## Consequences

- Unbound becomes a second service on the host, beside GatekeeperServer.
  Its installer must be verified before installation, and a signature cannot
  do it: `unbound_setup_1.26.3.exe` carries none. `Get-AuthenticodeSignature`
  reported `NotSigned` on Windows Server 2025 on 2026-12-11. NLnetLabs
  publishes a SHA-256 file and a PGP signature beside the installer. Verify
  one of them on the host.
- `src/policy` outputs RPZ records, which keeps the policy engine independent
  of Unbound internals and leaves CoreDNS zone files as a possible later
  format.
- `unbound-control reload` flushes the cache on every activation. The cache
  is cold after each policy change, which is acceptable for a one-device
  pilot.
- The control channel needs its own TLS setup on the host. Verify it in the
  lab and keep it on the loopback interface.
- If Unbound fails verification, supersede this record with CoreDNS or blocky.
- Each rule occupies two RPZ records.
- A blocked NXDOMAIN carries no SOA, while an upstream NXDOMAIN does. Its
  effect on client caching is unverified.
- The lab configuration differs from the pilot configuration in four settings,
  each commented in `tests/integration/dns/unbound.conf.in`: no user switch
  and no chroot, no validator, `test.` transparent because Unbound serves
  that zone from a built-in static zone, and `do-not-query-localhost: no` for
  an upstream on loopback.

## Sources

- Unbound download page, Windows section, with the SHA-256 file and the PGP signature beside the installer: https://nlnetlabs.nl/projects/unbound/download/
- `unbound.conf(5)`, `rpz:` section, `view:` and logging options: https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html
- `unbound.conf(5)` of Unbound 1.22.0, installed with the Homebrew build, read for the default `local-zone` contents and `do-not-query-localhost`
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
