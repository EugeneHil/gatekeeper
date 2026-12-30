# ADR 0009: Per-peer counters stay aggregate for the pilot

## Status

Proposed (2026-12-30).

## Context

[ADR 0006](0006-aggregate-counters.md) delivered the aggregate allow, deny
and error counters and recorded that per-peer policies "will need their own
record": nothing in `stats_noreset` breaks a policy action down by client.
Per-peer policies have since shipped ([ADR 0008](0008-unbound-views-and-per-client-rpz.md),
server-level RPZ zones scoped by tags), and the panel (ADR 0007, point 5)
now manages peers - so the question is live: what does the panel show per
peer?

The spike of 2026-12-30 ([transcript](../../tests/integration/dns/spikes/2026-12-30-per-peer-counters/transcript.md))
settled the factual part by experiment on the tags layout, on every
resolver version CI runs (1.22.0 macOS, 1.24.2 Ubuntu, 1.26.3 Windows):

1. `stats_noreset` moves aggregate counters only. No key carries a peer
   address, a tag or a view, whichever zone moved the action.
2. The resolver's log-based RPZ accounting (`rpz-log`) carries query names,
   which [ADR 0002](0002-resolver-selection.md) R5 keeps out of the default
   logs.
3. Per-peer resolver instances would give per-instance counters at the
   cost of N daemons, N control channels and N activation paths on one
   pilot host.
4. Per-peer views cannot scope RPZ at all ([ADR 0008](0008-unbound-views-and-per-client-rpz.md)).

## Decision (proposal)

- The panel keeps showing the aggregate counters of ADR 0006 and the audit
  trail; it shows no per-peer counter rather than a number nobody measured
  (the ADR 0006 availability rule, applied to peers).
- No per-peer counter source is adopted for the pilot. Rejected: log
  parsing (privacy rule), per-peer instances (operational cost), views
  (cannot isolate).
- The per-peer probe exists as a lab stand
  (`tests/integration/dns/test_per_peer_probe.py`): tagged peers by
  distinct source addresses, isolation per peer, and the pinned
  aggregate-only statistics feed. It travels with the resolver version
  matrix in CI.
- The per-peer counter question returns only with a design that changes
  the data path or the resolver topology, and that design needs its own
  record.

## Consequences

- The panel's counters route stays aggregate; a peer row that wants a
  "queries answered" figure must wait for this record to be superseded.
- The spike stand adds `unbound-control` (with generated lab-local key
  material) to the resolver versions the lab covers; it skips with a
  platform reason where the control tool or its setup script is missing.
- Nothing in the service or the store changes.
