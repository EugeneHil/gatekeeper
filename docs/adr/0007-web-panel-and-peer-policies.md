# ADR 0007: Web panel stack and per-peer policies

## Status

Accepted (2026-12-27). The owner accepted the record as proposed, with the
three open questions answered: (1) the macOS CI cost of
`brew install openssl@3` is accepted; (2) the pilot keeps one shared operator
password, and the per-admin-peer question returns with the second enrolment;
(3) no panel framework — the self-hosted HTTP subset stands. The
implementation follows this record; per-peer policies (point 5) are built
behind their own record work.

## Context

The plan requires a Guardian-style web panel on https://192.168.137.1:9444
with authenticated policy editing, session expiry, CSRF rejection and audit
entries, refusal to bind anything but the VPN interface, per-peer policies
behind peer isolation, and log privacy. The approved admin baseline is the
handoff's: HTTPS on 192.168.137.1 TCP 9444, exclusive bind, 9443 occupied by
an unknown owner, 9444 verified free once.

The stack is C++17 with FetchContent pins so far; the vcpkg manifest is
deliberately empty ([ADR 0005](0005-sqlite-persistence.md)). A TLS server is
the first dependency Gatekeeper itself would ship with, so this record exists
before any adoption, per AGENTS.md.

## Decision (proposal)

1. **TLS through OpenSSL 3.x, the family precedent.** `guardian-server`'s
   vcpkg manifest lists OpenSSL alone; the Guardian web panel speaks HTTPS.
   Gatekeeper links OpenSSL for the panel's TLS and the panel only. The
   self-signed certificate is generated at first run with OpenSSL's own API
   (2048-bit RSA, ten years, CN gatekeeper.panel) and kept outside Git next to
   the database.
   - Windows: vcpkg `openssl` in the manifest — the first service dependency
     that legitimately belongs there.
   - macOS/Ubuntu CI: the macOS preset gains a Homebrew OpenSSL hint
     (`brew install openssl@3` adds minutes to the macOS job; the owner is
     asked to accept this cost), Ubuntu uses `libssl-dev`.
   - Alternatives considered: LibreSSL (macOS-only, not on Windows), mbedTLS
     (smaller, but nothing in the family uses it), a non-TLS panel behind a
     local reverse proxy (a second service to install and review; the pilot
     host runs Guardian Server already, and the handoff forbids new host
     services without a record).
2. **A minimal self-hosted HTTP layer, no web framework.** The panel serves a
   handful of fixed routes (status, policy read/update, counters, audit
   tail). A 400-line HTTP/1.1 subset over the OpenSSL socket — request line,
   headers, content-length bodies, keep-alive off — keeps the review surface
   inside this repository. Routing happens on exact path matches; nothing
   dynamic is parsed from URLs.
   - Alternatives: Boost.Beast (drags in most of Boost), Crow or Drogon
     (framework-sized review for six routes), cpp-httplib (single header, but
     its TLS story would still be OpenSSL; the family would carry two HTTP
     stacks if Guardian ever grows one).
3. **Sessions and CSRF.** A session cookie (`HttpOnly; SameSite=Strict;
   Secure`) backed by a random 256-bit token in memory; one session at a time
   is enough for a one-admin pilot. Login is one operator password, stored
   hashed (PBKDF2-HMAC-SHA256, 200 000 iterations, per-install random salt,
   both in the SQLite store) — no plaintext password on disk. Every
   state-changing form carries a per-session CSRF token checked against the
   session; requests without it are rejected with 403 and audited.
4. **Bind discipline.** The panel binds 192.168.137.1:9444 exactly like the
   resolver binds DNS: an absent interface fails closed with a clear state on
   the panel's own status page, never a wildcard fallback (handoff rule). The
   certificate check and the bind happen before the panel accepts requests.
5. **Peer isolation and per-peer policies.** The resolver, not the panel, is
   the enforcement point. The unbound configuration gains `view` sections per
   peer (client-subnet views), each view loading that peer's RPZ pair;
   `access-control-view` maps the peer subnet to the view. The store keeps a
   `peers` table (allowed address, policy version reference, enrolment state).
   A query from an unknown peer address falls to a default view with an empty
   RPZ — the fail-open rule of the pilot. The plan asks to test peer
   isolation, unknown peers, expired mappings and forged source addresses;
   the last two are WireGuard's job (cryptokey routing drops spoofed sources)
   and the runbook states that boundary.
6. **Log privacy.** The panel shows aggregates from [ADR
   0006](0006-aggregate-counters.md) and policy decisions from the audit
   trail — never query names, never client addresses beyond the enrolled peer
   addresses the operator configured themselves. The default resolver log
   stays off; ADR 0002 R5 keeps its force.

## Open questions for the owner

- Accept the macOS CI cost of `brew install openssl@3` (~1-2 minutes per
  push) or restrict panel development to Windows CI?
- One shared operator password, or one per admin peer? The pilot has one
  operator; the password question matters for the second enrolment.
- Panel framework preference, if any, from the Guardian family review
  experience — the proposal assumes none exists yet.
- The unverified host rows of ADR 0001 (who owns 9443) remain the blocker for
  any 9444 work on the pilot host.

## Pilot port update

ADR 0001 assigns TCP 9445 to the pilot because Herald occupies TCP 9444. Set panel.port explicitly for this deployment. The service default remains 9444.

## Consequences

- OpenSSL becomes the first gatekeeper dependency in the vcpkg manifest; ADR
  0005's "manifest reserved for service libraries" reading starts to pay off.
- The HTTP subset is this repository's own code to review and fuzz — accepted
  in exchange for keeping the dependency tree flat.
- Per-peer policies touch the resolver template (views), the store (peers
  table) and the activation path (per-peer zone pairs). Each gets tests of its
  own before the panel exposes them.
