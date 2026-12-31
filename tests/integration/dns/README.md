# DNS lab fixture

Probes for the DNS design in [ADR 0001](../../../docs/adr/0001-dns-topology.md) and [ADR 0002](../../../docs/adr/0002-resolver-selection.md). Unbound runs in forwarding mode with two RPZ policy files, a controlled upstream answers synthetic names, and the probes record what the resolver really does.

## Files

| Path | Role |
| --- | --- |
| `run.py` | Starts the lab, runs the probes, renders a transcript. Modes: `local`, `serve`, `probe`. |
| `dnswire.py` | DNS wire codec for the probes over UDP and TCP. Standard library only. |
| `winhost.py` | Read-only PowerShell queries for a Windows host. Used for the socket listing and by the baseline collector. |
| `host_baseline.py` | Records the host rows ADR 0001 marks unverified. Reads only. |
| `run_tests.py` | Runs the tests and fails when one was skipped without naming a platform. |
| `rehearse.py` | Windows CI builds v0.1.0 and the candidate in Release mode, verifies both packages, then checks DNS, SQLite migration, counter growth and rollback. See the [release checklist](../../../docs/runbooks/release.md). |
| `test_gatekeeper.py` | Drives the `gatekeeper` CLI end to end: rendered policy files through `unbound-checkconf`, rename, reload, behaviour probe, rollback and recovery of a dead resolver. Needs `GATEKEEPER_BIN`. |
| `test_gatekeeper_server.py` | Runs `gatekeeper serve` against the real resolver: a changed policy applies without a restart, and the resolver keeps serving after the service stops. Needs `GATEKEEPER_BIN`. |
| `unbound.conf.in` | Resolver under test, written from ADR 0002. Rendered with the lab addresses. |
| `upstream.conf.in`, `test.zone` | Controlled upstream: a second Unbound, authoritative for `test.`, logging every query it receives. |
| `policy/exceptions.rpz`, `policy/blocks.rpz` | Baseline policy. Exceptions are read before blocks. |
| `transcripts/TEMPLATE.md` | Transcript template. Its last section lists what a loopback run cannot show. |
| `transcripts/2026-12-11-macos-unbound-1.22.0-loopback.md` | Local run: macOS, loopback, Unbound 1.22.0. |
| `transcripts/2026-12-11-windows-server-2025-unbound-1.26.3-loopback.md` | CI run: Windows Server 2025, loopback, Unbound 1.26.3 from the official installer, as a console process. |

## Run

Needs Python 3 and Unbound with `unbound-control` and `unbound-checkconf`, plus `openssl` on `PATH` for the control certificates. Neither `unbound-control-setup` script is used: the lab runs the same openssl commands itself. `unbound-control-setup.cmd` ends each step in `command || echo message && exit 1`, which cmd runs as `(command || echo) && exit 1`.

The programs are looked up on `PATH`, then in four Unix directories and in `%ProgramFiles%\Unbound`, where `unbound.exe` is accepted. Pass `--sbindir` for anything else.

Nothing is installed and host DNS settings are untouched. The resolver binds one address, and a wildcard address is refused. Each default local run selects a separate loopback port block and removes its temporary directory on success. Supplying any port option uses fixed ports, with defaults of 5302 for DNS, 5301 for the upstream and 8953 for control. The serve command also uses these defaults. The outage check allows up to 30 seconds for an actual SERVFAIL response.

```sh
python3 tests/integration/dns/run.py local --transcript tests/integration/dns/transcripts/<date>-<host>-unbound-<version>.md
python3 tests/integration/dns/run_tests.py
```

[CI](../../../.github/workflows/dns-lab.yml) builds the `gatekeeper` CLI first and exports it as `GATEKEEPER_BIN`, so the resolver-side activation of GK-3 runs on the same Ubuntu and Windows runners as the lab. To run the same locally:

```sh
cmake --preset macos && cmake --build --preset macos --target gatekeeper
GATEKEEPER_BIN="$PWD/build/macos/gatekeeper" python3 tests/integration/dns/run_tests.py
```

The gatekeeper tests skip, naming the platform, when `GATEKEEPER_BIN` is not set.

Pass `--keep` to keep the temporary directory, `--workdir DIR` to choose it, `--scope TEXT` to say in the transcript where the lab ran. The exit code is 0 only when every check passed and the lab ran to the end.

[CI](../../../.github/workflows/dns-lab.yml) runs the tests on GitHub's Ubuntu and Windows runners whenever the lab changes, with Unbound from the Ubuntu package and from the official installer. On Ubuntu the packaged `unbound` is confined by AppArmor and cannot read a lab directory under `/tmp`, so CI runs a copy of its programs from another directory.

For a lab with a second host, not yet exercised on the pilot host:

```sh
# on the resolver host: bind the tunnel address, allow the VPN range only
python3 run.py serve --listen 192.168.137.1 --port 53 --allow 192.168.137.0/24
# from an enrolled peer: five checks against the baseline policy
python3 run.py probe --target 192.168.137.1:53 --source 192.168.137.2
# from outside the VPN: passes only when nothing answers
python3 run.py probe --target 192.168.137.1:53 --expect-silence
```

Use the peer's actual tunnel address for `--source`. A bind failure, an
unreachable network, a malformed reply, a mismatched reply or DNS REFUSED
fails the outside check. Confirm the peer succeeds immediately before and
after the outside check and verify the outside route and firewall drops.
The Linux loopback ACL test verifies that a second source receives REFUSED
on both transports. It exercises resolver ACLs without testing the firewall.

## Per-peer policy probes

Use the controlled upstream in `test.zone` and the real service with a peer
policy containing just one block. The peer must own its source address.
For a peer blocking `example.test`, run:

```sh
python3 run.py probe --target 192.168.137.1:53 --source 192.168.137.2 --peer-block example.test
```

Use `--peer-block otherexample.test` for the inverse policy. Use
`--peer-block none` for an untagged source while another peer is enrolled.
The probe checks both names for A and AAAA over UDP and TCP. It requires
NXDOMAIN for the blocked name and the exact fixture addresses for allowed
names. After the last withdrawal, check the restored global policy with
the original baseline probe. These checks cover DNS behavior. Verify
WireGuard source ownership and rejection separately on the pilot network.

## Host baseline

```sh
python tests/integration/dns/host_baseline.py > baseline.md
```

Before the lab session, this records what ADR 0001 marks unverified about the Windows host: the operating system, the WireGuard service and processes, the tunnel adapter and its addresses, forwarding, NAT, who listens on TCP 53, 8443, 9443, 9444 and 9445 and on UDP 53, and the host's own resolvers. Each query is one PowerShell pipeline of `Get-*` cmdlets. It reads no command line, no WireGuard profile and no key, and it binds no port: the exclusive bind is repeated before installation. The exit code is 1 when a query did not run. The report holds internal addresses, so it stays outside Git.

On Windows, the optional `--check-bind` flag requires a successful baseline
and the approved address on wg-server. It briefly binds each pilot socket
exclusively and releases it without listening. Use it before installation
and after uninstall, with the pilot listeners stopped.

## What the lab shows

All on loopback, on one host. `serve` and `probe` were exercised in two processes on loopback as well.

| Area | Checks |
| --- | --- |
| Listener | A probe fails before the resolver starts. The resolver answers only on its configured address: nothing answers on the other loopback addresses, and its socket listing holds no wildcard listener on the resolver port. One configured with an unassigned address exits instead of binding elsewhere. |
| Forwarding | An allowed name resolves over UDP and TCP for A and AAAA, with the upstream's addresses. |
| Blocks | A blocked name and its children answer NXDOMAIN over UDP and TCP, and never reach the upstream. The name exists upstream, so only the policy can answer NXDOMAIN. |
| Exceptions | An exception and its children inside a blocked name are forwarded. |
| Cache | A repeated query does not reach the upstream. A reload makes the next query reach it again. |
| Policy update | A validated update blocks a name that was allowed and cached a moment before. The previous policy is activated again. |
| Validation | `unbound-checkconf` rejects a malformed and a missing policy file: by its exit status, or by what it reports when it exits 0. Nothing changes while it does. |
| Outage | A forwarded name answers SERVFAIL, blocked names still answer NXDOMAIN, and recovery needs no restart. |
| Logs | The default resolver log was written and holds none of the probe names. |

"Rollback" here is a second validated activation. Recovery from a failed activation, which restores the previous files and starts the service again, is Gatekeeper's own work and is not shown by the lab.

The transcript also records observations without a verdict: SERVFAIL and recovery timing, the shape of a blocked NXDOMAIN, what a reload does with a malformed file that skipped validation, and what a blocked name answers afterwards.

## What the runs changed in the design

1. **`unbound-checkconf` is not a validator on every version.** On macOS with Unbound 1.22.0 and on Ubuntu with 1.24.2 it exits 1 on a malformed and on a missing policy file. On Windows Server 2025 with 1.26.3 it exits 0 on both and reports them on standard error, once as an error and once as a warning. Gatekeeper has to treat any error or warning from `unbound-checkconf` as a rejection, not only a non-zero exit.
2. **A reload with a malformed policy file fails two ways.** On 1.22.0 the resolver stopped while `unbound-control reload` answered `ok`. On 1.26.3 for Windows the resolver kept running and forwarded a blocked name. Gatekeeper cannot count on the resolver failing closed. It validates a candidate before renaming it, confirms that the daemon answers after a reload, and has to confirm that the policy is in force.
3. **Zone order beats specificity.** A wildcard exception in the first zone let a more specific block in the second zone through. Gatekeeper has to reject an exception that covers a blocked name.
4. **A rule needs two RPZ records.** A bare trigger matches one name only. With the wildcard record removed, `example.test` still answered NXDOMAIN while `www.example.test` was forwarded. The wildcard covers children at any depth.
5. **The trigger sits inside the RPZ zone, and nothing else enforces it.** On 1.22.0 and 1.24.2 `unbound-checkconf` refuses `outside.test.` as an owner name: the record is not a subdomain of the zone's name. On 1.26.3 for Windows it accepts the file and reports nothing, and the resolver ignores the record. A trigger outside its zone never blocks, so a rule is written as `example.test.blocks.rpz.gatekeeper.test. CNAME .`, and Gatekeeper has to confirm that a rule takes effect.
6. **Names under `test.` need `local-zone: "test." transparent`.** Unbound serves them from a built-in static zone otherwise, which answers NXDOMAIN without asking the upstream and lets a block check pass for the wrong reason.
7. **RPZ needs the `respip` module.** `module-config: "respip iterator"` in the lab, without the validator because the controlled upstream is unsigned.
8. **A blocked NXDOMAIN carries no SOA**, while an upstream NXDOMAIN does. A client has nothing to cache the block by.

The transcripts record items 1 to 5 and 8. Items 6 and 7 were seen on 1.22.0 while the lab was built, in runs that left no transcript.

Whether item 1 comes from the version or from the platform is not separated: 1.26.3 ran on Windows only, 1.24.2 on Ubuntu only. The lab configuration also differs from the pilot configuration in four settings, each commented in `unbound.conf.in`: no user switch and no chroot, no validator, `test.` transparent, and `do-not-query-localhost: no` for an upstream on loopback.
