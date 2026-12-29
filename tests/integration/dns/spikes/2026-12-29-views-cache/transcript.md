# Spike transcript: do Unbound views share a cache, and why does a peer see another peer's block?

Date: 2026-12-29. Host: macOS (Apple Silicon), Unbound 1.22.0 (Homebrew), dig 9.10.6.
Run: `run/spike.sh A-first` and `run/spike.sh B-first` (each restarts both daemons
fresh, so no answer is served from cache). The upstream is a second Unbound on
127.0.0.1:5454 serving `test.` from `run/upstream.zone` and logging every query.

Stand: one resolver, port 5399, two views selected by `access-control-view`:
`va` = 127.0.0.1 (RPZ zone blocking `blocked.test`), `vb` = ::1 (RPZ zone
blocking `other.test`, plus `local-data` `vb-only.test. A 198.51.100.7`).
Both views carry `local-zone: "test." nodefault` - a view that defines any
`local-zone` does not inherit the server-level list, so without this line
every name under `test.` died in the built-in empty zone and nothing was
forwarded (first finding, observed while setting the stand up).

## Discrimination matrix (fresh daemon per run)

Ordering B-first, `::1` (view `vb`) asks first:

```
127.0.0.1   blocked.test     NXDOMAIN  -     <- va's own zone, expected
::1         blocked.test     NXDOMAIN  -     <- vb has NO zone for it
127.0.0.1   unblocked.test   NOERROR   198.51.100.2
::1         unblocked.test   NOERROR   198.51.100.2
queries the upstream saw:
   2 127.0.0.1                                <- only the two unblocked names
```

`vb` received NXDOMAIN for `blocked.test` on the **first** query of a **fresh**
daemon, and the upstream never saw the name. That rules out a shared message
cache: there was no answer to share. The RPZ zone declared inside view `va`
was applied to `vb`'s response path directly.

Ordering A-first after a fresh restart repeats the same two NXDOMAINs for
`blocked.test` and NOERROR for `unblocked.test` from both addresses.

With each view carrying its own zone (`va`: `blocked.test`, `vb`: `other.test`)
and a view-local `local-data` name, both directions leak and local data does
not:

```
::1         other.test      NXDOMAIN   -            <- vb's own zone, expected
::1         vb-only.test    NOERROR    198.51.100.7 <- vb's local-data, expected
::1         blocked.test    NXDOMAIN   -            <- va's zone leaked into vb
127.0.0.1   other.test      NXDOMAIN   -            <- vb's zone leaked into va
127.0.0.1   vb-only.test    NXDOMAIN   -            <- vb's local-data stays in vb
```

So view selection itself is correct (the `local-data` answer is exclusive to
its view), and the leak is exactly the RPZ/respip zone set: zones declared in
any view apply to every client.

## Round 2: server-level RPZ scoped by tags (spikes/tags-round1)

Same stand, but the RPZ zones moved to the server section with `tags:` and the
clients got tags through `access-control-tag` (`127.0.0.1 -> peer-a`,
`::1 -> peer-b`; tags declared with `define-tag`):

```
127.0.0.1   blocked.test    NXDOMAIN  -            <- tagged peer-a, own zone
127.0.0.1   other.test      NOERROR   198.51.100.9 <- peer-b's zone NOT applied
127.0.0.1   unblocked.test  NOERROR   198.51.100.2
::1         blocked.test    NOERROR   198.51.100.1 <- peer-a's zone NOT applied
::1         other.test      NXDOMAIN  -            <- tagged peer-b, own zone
::1         unblocked.test  NOERROR   198.51.100.2
```

True per-client isolation in both directions on 1.22.0. `other.test` exists in
the upstream zone (198.51.100.9), so the NOERROR is a real upstream answer, not
an artefact of a missing record.

## Consequences for per-peer policies

1. The #13 defect (a peer receives another peer's block on 1.24.2/1.26.3) is
   not a cache question and not a view-selection question: RPZ inside views is
   effectively global. The 1.22.0 single-peer run passed because one view's
   zone happened to match what everybody should see.
2. The mechanism that scopes RPZ per client is server-level zones with `tags:`
   plus `access-control-tag` per peer address. Verified on 1.22.0; portability
   to CI's 1.24.2 and 1.26.3 is probed in `probe/rpz-tags-isolation` (see the
   spike PR and the #13 comment).
3. Open for the tags design: a peer whose policy is "the resolver's own policy"
   carries no per-peer zone; whether an untagged base zone still applies to
   tagged clients needs the same kind of matrix (asked in the probe).
