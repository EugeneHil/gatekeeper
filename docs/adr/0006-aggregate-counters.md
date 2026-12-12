# ADR 0006: Aggregate counters from resolver statistics

## Status

Proposed (2026-12-12).

## Context

The plan asks for aggregate allow, deny and error counters with retention,
and for raw queries, credentials and client addresses to stay out of the
default logs. Gatekeeper is not on the DNS data path: Unbound answers the
queries, so the counters have to come from the resolver without turning the
query log on.

## Decision

The service polls `unbound-control stats_noreset` on every scheduler tick and
keeps only the aggregate deltas in SQLite (`src/stats_sampler`):

| Counter | Source keys | Notes |
| --- | --- | --- |
| deny | `total.num.query.rpz.nxdomain`, `total.num.query.rpz.drop` | RPZ action counters. |
| error | `total.num.answer.rcode.SERVFAIL`, `total.num.answer.rcode.REFUSED` | Upstream failures. |
| allow | `total.num.queries` minus deny and error | Exact only when the RPZ counters exist. |

Availability is reported, never guessed: `counts_allow()`, `counts_deny()` and
`counts_error()` say whether the connected resolver version exposes the keys.
The panel (GK-4) must present a counter as unavailable instead of showing a
zero that nobody measured.

Observed on 2026-12-12: Unbound 1.22.0 on macOS with `extended-statistics: yes`
reports the rcode counters and `total.num.queries`, but no RPZ action counters,
so deny is unavailable there and allow is not reported as exact. The lab
transcripts of this PR record the same observation for CI's 1.24.2 and 1.26.3.
`extended-statistics: yes` is therefore part of the resolver template; it is
aggregate-only and privacy-safe.

Rejected:

- Turning `rpz-log` on and parsing the log: the log carries query names, which
  R5 of [ADR 0002](0002-resolver-selection.md) keeps out of the default logs.
- Proxying DNS through Gatekeeper to count on the data path: a second resolver
  implementation, exactly what the resolver ADR exists to avoid.
- Per-peer counters at this stage: the resolver reports no per-client RPZ
  breakdown without views and per-client zones. Per-peer policies and their
  counters are GK-4's next step and will need their own record.

## Consequences

- One `stats_noreset` round trip per poll tick on the loopback control
  channel; negligible for the pilot.
- `stats_noreset` resets the resolver's counters on every poll, so restarts
  of Gatekeeper never double-count.
- The counters table stays per policy version and per day; retention prunes by
  day, on start and on demand.
- When per-peer policies arrive, their counters will need a different source
  (a view-based resolver layout or a policy decision point on the data path);
  this record covers the aggregate feed only.
