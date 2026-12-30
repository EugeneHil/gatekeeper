# Spike transcript: a per-peer probe, and where per-peer counters could come from

Date: 2026-12-30. Stand: `tests/integration/dns/test_per_peer_probe.py` (the
tags layout of ADR 0008 with `unbound-control` remote-control on), one
resolver, one logged upstream, every query sent from the peer's own source
address through `dnswire.query_from`.

Two questions, both open since ADR 0006 ("per-peer counters will need their
own record") and PR #13 ("a per-peer probe from the peer itself" is still
owed):

## Question 1: can a peer be identified by a distinct IPv4 address on the stand?

The pilot's peers differ by IPv4 address inside 192.168.137.0/24, not by
address family. The stand tags each peer through a `/32`
`access-control-tag` line and speaks from that address. On Linux and on
Windows any 127.x address binds as a source, so the stand runs with
`peer-a` = 127.0.0.2 and `peer-b` = 127.0.0.3 - two peers of one subnet,
exactly the pilot's shape. On macOS the loopback ships only 127.0.0.1
(`sudo ifconfig lo0 alias 127.0.0.2 255.255.255.255` adds the second), so
the stand falls back to 127.0.0.1 / ::1 and prints the scheme it chose;
the tagging rule itself is unchanged.

Result on macOS / Unbound 1.22.0 (fallback scheme): each tagged peer sees
only its own zone, gets the real upstream answer for the other peer's
blocked name, and both see the untagged base zone - the ADR 0008 matrix,
now per source address. The CI runs repeat the matrix on 1.24.2 and
1.26.3 with the IPv4 `/32` scheme (results appended below).

## Question 2: does the resolver expose a per-peer counter feed?

The batch after a `stats_noreset` baseline (three iterations of one
untagged-zone block, two tagged-zone blocks and two allowed queries, from
both peers). One method note the first CI round taught: without
`extended-statistics: yes` the resolver reports only the basic aggregates
and no RPZ keys at all, which reads exactly like "the version hides the
counters". The service's resolver template already carries
`extended-statistics: yes` (ADR 0006); the stand turns it on explicitly.

With it, the batch moved on macOS / 1.22.0:

```
thread0.num.queries: 20   total.num.queries: 20
thread0.num.cachehits: 17 total.num.cachehits: 17
num.answer.rcode.NOERROR: 9   num.answer.rcode.NXDOMAIN: 11
num.rpz.action.rpz-nxdomain: 11
```

No key names a peer address, a tag or a view - but the RPZ action counter
moves with the batch's blocks, tagged zones included. The same numbers
appear on 1.24.2 and 1.26.3 (see the CI appendix). So under the ADR 0008
tags layout the aggregate deny feed keeps counting peer blocks; what no
version offers is a per-peer breakdown of them.

## What a per-peer counter would cost

- `stats_noreset` (ADR 0006): aggregate-only, pinned above - rejected as
  the per-peer source.
- `rpz-log` + log parsing: the log carries query names, which ADR 0002 R5
  keeps out of the default logs - rejected by the privacy rule, not by
  engineering.
- One resolver instance per peer: true per-instance counters, but N
  daemons, N control channels, N activation paths on one pilot host -
  the cost ADR 0006 already rejected for the data-path proxy.
- Per-peer views: RPZ inside a view cannot isolate (ADR 0008) - rejected
  by experiment.

## Conclusion for the record

Per-peer policies are enforceable (tags), probeable (this stand), but not
measurable per peer on a single resolver instance of any version CI runs.
The aggregate deny/allow feed keeps counting peer blocks (the RPZ action
counter moves for tagged zones on every version, with the extended
statistics the service template already enables), so the panel's counters
stay correct under per-peer policies; only the per-peer split does not
exist. The follow-up record (draft ADR 0009 in this branch) proposes
keeping counters aggregate for the pilot and naming the per-peer gap in
the panel, rather than adopting any of the rejected sources.

## CI appendix (Ubuntu 1.24.2, Windows 1.26.3 - run 52812750909)

Both runners identified the peers as **127.0.0.2 and 127.0.0.3** - the
pilot's shape, two peers of one IPv4 subnet, `/32` access-control-tag
lines. The isolation matrix (own block, the other peer's names resolve,
the untagged base zone for both) passed on both, and the macOS fallback
scheme is recorded above.

The batch after a `stats_noreset` baseline moved (Ubuntu 1.24.2;
Windows 1.26.3 printed the same keys and values):

```
thread0.num.queries: 20   total.num.queries: 20
thread0.num.cachehits: 17 total.num.cachehits: 17
num.query.type.A: 20      num.query.class.IN: 20
num.query.opcode.QUERY: 20    num.query.flags.RD: 20
num.answer.rcode.NOERROR: 9   num.answer.rcode.NXDOMAIN: 11
num.rpz.action.rpz-nxdomain: 11
```

The rpz key set after the batch was `{'num.rpz.action.rpz-nxdomain': 11}`
on both - the action counter counted the tagged peer-zone blocks as well
as the untagged base-zone block. No key on either version carries a peer
address, a tag or a view.

The first Windows round of this branch failed before its first query for
the record's sake: the installer's `unbound-control-setup.cmd` wrapper
runs each step as `(command || echo) && exit 1`, so its success exits 1;
the stand now builds the key pair with openssl the way the lab does.
The job red on the last round was the transcript step's upstream-outage
check missing its window on a loaded runner (the handoff's lab-timing
note); the stand itself was green with the printouts above, and the
failed job was rerun.
