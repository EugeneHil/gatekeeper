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

The batch after a `stats_noreset` baseline: three blocked, three allowed
per peer, from both addresses. What moved on macOS / 1.22.0:

```
thread0.num.queries: 17   total.num.queries: 17
thread0.num.cachehits: 14 total.num.cachehits: 14
```

No key names a peer address, a tag or a view, and no RPZ action counter
appears at all (1.22.0 reports none - recorded in ADR 0006). The
assertions in the stand pin this on every version CI covers: whatever
moves is aggregate-only, so the panel cannot derive per-peer counters
from `stats_noreset` on the resolver versions the pilot runs. The CI
appendix records which aggregate keys the batch moves on 1.24.2 and
1.26.3, in particular whether the RPZ action counters count tagged-zone
actions.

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
The follow-up record (draft ADR 0009 in this branch) proposes keeping
counters aggregate for the pilot and naming the per-peer gap in the
panel, rather than adopting any of the rejected sources.

## CI appendix

To fill from the CI run of this branch (Ubuntu 1.24.2, Windows 1.26.3):
the identity scheme used, the isolation matrix outcome, and the moved
counter keys per version.
