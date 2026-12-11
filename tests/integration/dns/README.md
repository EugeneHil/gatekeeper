# DNS lab fixture

Probes for the DNS design in [ADR 0001](../../../docs/adr/0001-dns-topology.md) and [ADR 0002](../../../docs/adr/0002-resolver-selection.md). Unbound runs in forwarding mode with two RPZ policy files, a controlled upstream answers synthetic names, and the probes record what the resolver really does.

## Files

| Path | Role |
| --- | --- |
| `run.py` | Starts the lab, runs the probes, renders a transcript. Modes: `local`, `serve`, `probe`. |
| `dnswire.py` | DNS wire codec for the probes over UDP and TCP. Standard library only. |
| `unbound.conf.in` | Resolver under test, written from ADR 0002. Rendered with the lab addresses. |
| `upstream.conf.in`, `test.zone` | Controlled upstream: a second Unbound, authoritative for `test.`, logging every query it receives. |
| `policy/exceptions.rpz`, `policy/blocks.rpz` | Baseline policy. Exceptions are read before blocks. |
| `transcripts/TEMPLATE.md` | Transcript template. Its last section lists what a loopback run cannot show. |
| `transcripts/2026-12-11-macos-unbound-1.22.0-loopback.md` | Local run: macOS, loopback, Unbound 1.22.0. |

## Run

Needs Python 3 and Unbound with `unbound-control`, `unbound-checkconf` and `unbound-control-setup`, plus `openssl` on `PATH` for the control certificates. Nothing is installed and host DNS settings are untouched. Everything binds loopback, on ports 5301 to 5303 and 8953 to 8955, inside one temporary directory that is removed when the run passes.

```sh
python3 tests/integration/dns/run.py local --transcript tests/integration/dns/transcripts/<date>-<host>-unbound-<version>.md
python3 -m unittest discover -s tests/integration/dns -p "test_*.py"
```

Pass `--sbindir` when Unbound is not on `PATH`, `--keep` to keep the temporary directory, `--workdir DIR` to choose it. The exit code is 0 only when every check passed and the lab ran to the end.

For a lab with a second host, not yet exercised on the pilot host:

```sh
# on the resolver host: bind the tunnel address, allow the VPN range only
python3 run.py serve --listen 192.168.137.1 --port 53 --allow 192.168.137.0/24
# from an enrolled peer: five checks against the baseline policy
python3 run.py probe --target 192.168.137.1:53
# from outside the VPN: passes only when nothing answers
python3 run.py probe --target 192.168.137.1:53 --expect-silence
```

## What the local run shows

All on loopback, on one host. `serve` and `probe` were exercised in two processes on loopback as well.

| Area | Checks |
| --- | --- |
| Listener | A probe fails before the resolver starts. The resolver answers only on its configured address, and one configured with an unassigned address exits instead of binding elsewhere. |
| Forwarding | An allowed name resolves over UDP and TCP for A and AAAA, with the upstream's addresses. |
| Blocks | A blocked name and its children answer NXDOMAIN over UDP and TCP, and never reach the upstream. The name exists upstream, so only the policy can answer NXDOMAIN. |
| Exceptions | An exception and its children inside a blocked name are forwarded. |
| Cache | A repeated query does not reach the upstream. A reload makes the next query reach it again. |
| Policy update | A validated update blocks a name that was allowed and cached a moment before. Rollback restores the previous policy. |
| Validation | `unbound-checkconf` rejects a malformed and a missing policy file. Nothing changes while it does. |
| Outage | A forwarded name answers SERVFAIL, blocked names still answer NXDOMAIN, and recovery needs no restart. |
| Logs | The default resolver log holds none of the probe names. |

The transcript also records observations without a verdict: SERVFAIL and recovery timing, the shape of a blocked NXDOMAIN, and what a reload does with a malformed file that skipped validation.

## What the local run changes in the design

Observed on Unbound 1.22.0. None of it is confirmed on 1.26.3 or on Windows.

1. **A rule needs two RPZ records.** A bare trigger matches one name only. `example.test` was blocked while `www.example.test` was forwarded until a `*.example.test` record joined the zone. The wildcard covers children at any depth, and the trigger has to sit inside the RPZ zone: `example.test.blocks.rpz.gatekeeper.test. CNAME .`
2. **A reload with an unreadable policy file stops the resolver.** `unbound-control reload` still answered `ok`, then the daemon failed with `auth_zones could not be setup`. `unbound-checkconf` rejected the same file first. Gatekeeper therefore validates a candidate before renaming it and confirms that the daemon answers after a reload.
3. **Zone order beats specificity.** A wildcard exception in the first zone let a more specific block in the second zone through. Gatekeeper has to reject an exception that covers a blocked name.
4. **Names under `test.` need `local-zone: "test." transparent`.** Unbound serves them from a built-in static zone otherwise, which answers NXDOMAIN without asking the upstream and makes a forwarding check pass for the wrong reason.
5. **RPZ needs the `respip` module.** `module-config: "respip iterator"` in the lab, without the validator because the controlled upstream is unsigned.
6. **A blocked NXDOMAIN carries no SOA**, while an upstream NXDOMAIN does. A client has nothing to cache the block by.

The lab configuration differs from the pilot configuration in four settings, each commented in `unbound.conf.in`: no user switch and no chroot, no validator, `test.` transparent, and `do-not-query-localhost: no` for the upstream on loopback.
