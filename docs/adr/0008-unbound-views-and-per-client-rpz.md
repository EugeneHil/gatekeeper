# ADR 0008: Unbound views and per-client RPZ scoping

## Status

Accepted. Supersedes the per-peer view layout in ADR 0007, point 5.

## Context

ADR 0007 (point 5) builds per-peer policies as one Unbound view per peer, each
view carrying the peer's RPZ zone pair, with `access-control-view` mapping the
peer's tunnel address to its view. The first two-peer lab runs (PR #13) showed
a peer receiving another peer's block on Unbound 1.24.2 and 1.26.3, and the
question "do views share one message cache" was left open - it decides between
two very different remedies. This record settles the question by experiment
instead of by manual reading.

## Findings (experiment, not manual reading)

The spike of 2026-12-29 ([transcript](../tests/integration/dns/spikes/2026-12-29-views-cache/transcript.md))
ran one resolver with two views selected by source address, each view carrying
its own RPZ zone, plus a view-local `local-data` name, against a logged
upstream, on Unbound 1.22.0 (macOS):

1. **RPZ declared inside a view applies to every client, in both directions.**
   Each view's zone NXDOMAINs names for clients of the *other* view as well.
   The upstream log shows those names never reached it: the rewrite happens on
   the response path before the view distinction has any effect.
2. **It is not a cache effect.** On a fresh daemon, the very first query for a
   name that only the other view blocks already comes back NXDOMAIN, with no
   prior query and no upstream round trip to cache. "Views share one message
   cache" is answered: irrelevant - the zone set itself is global.
3. **View selection and view-local `local-data` work as documented.** A
   `local-data` declared in one view answers only that view's clients. Views
   are separate contexts; only the RPZ zone set leaks.
4. A view that declares any `local-zone` does **not** inherit the server-level
   `local-zone` list. The resolver template must repeat the service's
   `local-zone` entries inside every view (the earlier note in HANDOFF said
   views inherit `local-zone`; that holds only for views without their own
   list - corrected here and in HANDOFF).
5. **Server-level RPZ with `tags:` plus `access-control-tag` scopes zones per
   client correctly on 1.22.0**: each tagged client sees only its own zone,
   in both directions, with real upstream answers for the other peer's
   blocked names.

## Decision

- Per-peer policies must not declare RPZ inside views. The enforcement point
  moves to server-level RPZ zones scoped by tags: the service renders one
  zone pair per peer with `tags: gatekeeper_peer_<address>` and one `access-control-tag`
  line per enrolled address.
- The service uses no per-peer views. Each enrolled IPv4 address maps to
  one unique tag. Both zones carry that tag. Withdrawal removes the mapping
  and both zones from the generated configuration.
- The matrix in PR #15 confirmed that untagged zones also apply to tagged
  clients. The pilot therefore renders empty global zones while peers are
  enrolled. Unknown clients resolve freely. Removing the last peer restores
  the global policy.

## Verification

Run the two-source service lab and the tag matrix on each CI resolver.
