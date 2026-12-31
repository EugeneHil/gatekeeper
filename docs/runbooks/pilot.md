# Gatekeeper pilot runbook

The rehearsal the plan requires before any client enrolls. Written from
[ADR 0001](../adr/0001-dns-topology.md), [ADR 0002](../adr/0002-resolver-selection.md)
and the [handoff](../HANDOFF.md). Every step that touches the live host is
marked **[host]** and waits for the owner's explicit rollout approval; the
loopback lab rehearsal is **[lab]** and can run anywhere Unbound runs.

Rules that hold for every step: synthetic names in notes and tickets, real
values (addresses, ports, keys) stay outside Git, and the Guardian service on
0.0.0.0:8443 must answer before and after every change.

## 0. Preconditions **[host]**

1. Read the baseline: `python tests/integration/dns/host_baseline.py > baseline.md`
   (output stays outside Git). Confirm every row ADR 0001 marks unverified.
2. With the pilot listeners stopped, run `python tests/integration/dns/host_baseline.py --check-bind > bindings.md` outside Git. Require exit 0 and three successful exclusive binds on wg-server (UDP 53, TCP 53 and TCP 9445). Each socket is released immediately.
3. Verify the Unbound installer before installing it:
   `Get-AuthenticodeSignature unbound_setup_1.26.3.exe` reports `NotSigned`;
   compare the SHA-256 against the file NLnetLabs publishes beside it, or
   check its PGP signature. Record the hash in the ticket.
4. Guardian health check passes (HTTPS on 0.0.0.0:8443).
5. Client DNS and route settings are recorded outside Git, per client, before
   anything changes.

## 1. Install **[host]**

1. Install Unbound from the verified installer; keep the default service name.
2. Copy Gatekeeper's state directory (service config from
   `config.example.json`, resolver template, empty database) onto the host;
   set panel.port to 9445 explicitly. Keep secrets out of Git. Restrict the state directory to the service
   account: the database, the audit trail and the zone files live there, and
   the activation replaces files inside it by name.
3. `gatekeeper serve --config service.json` first as a console process. Do not
   register the service until the console run is green.

## 2. First run **[host]**

1. Start the service. Expect `service running` and a `service.started` audit
   line; expect `policy.activated` once the policy source holds a policy.
2. Confirm the resolver listens on 192.168.137.1 only (no wildcard, nothing on
   the other addresses) and the panel port answers only on 192.168.137.1.
3. Use the isolated lab and controlled upstream for the synthetic names. From the enrolled peer run `python tests/integration/dns/run.py probe --target 192.168.137.1:53 --source 192.168.137.2` with its actual tunnel address.
4. From a routed test host outside the VPN run `python tests/integration/dns/run.py probe --target 192.168.137.1:53 --expect-silence`. Confirm the route and firewall drops for both transports. Repeat the peer probe immediately afterwards. An unrouted private address cannot establish isolation.
5. Check `unbound-control stats_noreset` reports the RPZ keys (ADR 0006); the
   panel shows deny as available only then.

## 3. Verification per client

Keep a separate record outside Git for each Mac and iPhone. Use the same
network for the before and after comparisons. Record the date, device,
Bridger build, and the outcome of each check without copying the profile,
keys, endpoint name or DNS query log.

| Phase | Evidence required |
| --- | --- |
| Before connection | Resolve the VPN endpoint with the existing system resolver. Record the selected DNS servers and route to the resolver address. |
| Connected | Confirm the imported DNS server and route to 192.168.137.1 use the tunnel. Verify the peer address and the selected interface for IPv4 and IPv6 DNS. Check both DNS transports against the controlled upstream. |
| Disconnected | Compare DNS servers and routes with the baseline. Resolve the endpoint again and confirm a fresh lookup uses the original resolver. |

If Bridger cannot import DNS and routes, use a controlled WireGuard client
for the lab and keep Bridger acceptance open on both devices.

For the one opt-in client, run the lab probe set above, then:

- Check the server-side peer binding against the assigned tunnel /32. Use
  the [per-peer probe](../../tests/integration/dns/README.md#per-peer-policy-probes)
  from the enrolled client. For a withdrawn mapping, verify that the old
  policy disappears. With another peer still enrolled the old address is
  untagged. After the last withdrawal the global policy returns.
- In the isolated tunnel lab, confirm that a source outside the peer's
  allowed range is rejected by WireGuard before reaching the resolver.
  Record the rejection and the successful control probe from the assigned
  address. A DNS response for an untagged address alone cannot establish
  WireGuard source ownership.
- Repeat the source-bound probes after reconnect, sleep and wake, and the
  Wi-Fi to cellular transition. Compare the selected resolver and tunnel
  route with the connected baseline. After restoring the original profile,
  repeat the disconnected checks above.

- allowed name resolves over UDP and TCP, blocked name and children answer
  NXDOMAIN and never reach the upstream (upstream log or counters),
- a cached allowed name is blocked immediately after a policy change,
- an upstream outage answers SERVFAIL (not NXDOMAIN) and recovers without a
  restart,
- reconnect, sleep/wake, and Wi-Fi-to-cellular transitions re-resolve through
  the tunnel,
- the browser's encrypted DNS is off or overridden; record what the browser
  does with DoH defaults (ADR 0001 lists this as a known bypass),
- the audit trail shows the policy events and nothing else; the resolver log
  holds no query names.

Record each result with the date and the client in this file under
"Results". A check that cannot pass is a blocker for the next client, not a
note.

## 4. Rollback **[host]**

Rehearse this before the first client, not during an incident:

1. Restore the client's original DNS and routes first; reconnect; confirm the
   previous resolver answers.
2. Stop the Gatekeeper service (`gatekeeper serve` exits on Ctrl-C; the
   resolver keeps serving and must then be stopped via `unbound-control stop`).
3. Remove only Gatekeeper's own firewall rules, if any were added.
4. Re-check Guardian and VPN health.
5. The database, audit trail and zone files stay on disk for the post-mortem;
   the next start re-renders the last good policy from the database.

Uninstall: stop the service, remove the state directory, remove the Unbound
service, re-run the exclusive-bind check to confirm 53/9445 are free again.

## 5. Limits observed so far

From the loopback lab (2026-12-11, ADR 0002):

- DNS queries show lookups, not page visits.
- Browser encrypted DNS and cached answers can bypass domain decisions; a
  blocked NXDOMAIN carries no SOA, so clients have nothing to cache the block
  by.
- A malformed policy file that skips validation can stop the resolver
  (1.22.0) or silently drop the blocks (1.26.3 for Windows): the service
  validates and probes, but the rehearsal must confirm this on the host.
- The Windows installer is unsigned; integrity rests on the published hash.

## Results

*(to be filled during the rehearsal; one line per check per client, with the
date)*
