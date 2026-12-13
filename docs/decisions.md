# Decisions (2026-11-25)

These answer the open questions in the (unpublished) design spec, §11. They are the input to Phase 0; revisit them only with a concrete reason.

| # | Question | Decision | Consequence |
|---|---|---|---|
| 1 | What kind of trunk is first? | **Any SIP peer**: carrier, PBX or direct endpoint. Assume IP-authenticated initially. | Config uses `peers` with per-peer `allow` and `match_field`. No REGISTER in the first build; keep the field optional for a real registration trunk. |
| 1b | NAT / double `Record-Route` | Not yet known; design supports both. Single `Record-Route` when the two listen addresses are the same, otherwise two (RFC 5658 order: LAN/outgoing on top, peer-facing below). | Reference config has both modes; both were wire-tested in Phase 0 (`traces/kamailio*`). The production choice still depends on the real peer's reachability. |
| 2 | Build or configure? | **Build, with Kamailio as the reference and fallback.** Phase 0 reference config comes first. | Wire tests run against the reference first; any divergence is a bug in one of them. |
| 3 | `Record-Route` on? | **Yes** (carried over from the spec's recommendation). | BYE visibility and `least-calls` work; in-dialog requests are loose-routed. |
| 4 | Simultaneous forking? | **Out of scope.** Serial failover only. | No forking state; one call → one active member. |
| 5 | Language/stack | Probe both; recommendation is **Go + `emiago/sipgo`**, compile-checked in a throwaway Go 1.25 container. | See [`stack-probe.md`](stack-probe.md) and [`probes/sipgo-compile/`](probes/sipgo-compile/). Rust remains an option if its proxy conformance gaps close. |
| 6 | Caller-ID policy | No decision yet. Prefer PBX-side normalisation or PAI; never rewrite `From` in v1. | Config has no `rewrite.from_user`. |
| 7 | Initial pool members | Not fixed. Example uses two lab PBXs on `127.0.0.1:5071/5072`; real members are set per deployment. | Dispatcher list is data, not compiled in. |
| 8 | Failover timers | Keep the spec defaults for now: 2 s attempt timeout, 8 s setup deadline; confirm against the real peer before production. | Reference config sets both per attempt with `t_set_fr()`: 2 s to any response (100 stops it), then whatever is left of the 8 s deadline (counted from the caller's INVITE) until the first 18x; after that up to 3 min of ringing. |
| 9 | UI timing | Config file + CLI checker/tester first; web UI in phase 4. | No API/UI in Phase 0. |

## Working name

The spec called "SIP Leaf" provisional and asked for a rename before code. The
name is **CallStork** (decided 2026-11-25, #4): it delivers each call to the
right home, and it joins the family of call tools named after birds. The binary
and its commands are `callstork` (`callstork check`, `callstork test`) and the
repository is `callstork`. The name stays out of config keys, SIP headers and
metric labels, so a later rename would not change the wire behaviour or the
config contract. The docs and tests keep "the leaf" for the dispatcher role.

## What changed from the spec's examples

- `carriers:` → `peers:` in `config/example.yaml`, for decision 1.
- `match_field: request_uri_user | to_user` is retained; `to_user` is useful for
  registration trunks and for PBXs that send the DID in `To`.
- `register:` is retained as an optional peer block but marked "not in v1".
- Source allowlists are per peer group, not a single global carrier CIDR list.

## Go version (2026-11-25)

Phase 1 code targets **Go 1.26**, not the 1.25 used for the stack probe:
`sipgo` v1.7.4 pulls in `github.com/gobwas/ws`, whose fix for GO-2026-6940
(unbounded allocation from a peer-declared frame length) is in v1.5.0, which
requires Go 1.26. `govulncheck` runs in CI and reports no known
vulnerabilities.

## In-dialog relay destination (#42)

An in-dialog request (To has a tag, our Route on top) was relayed from any
allowlisted peer, or from a LAN-side address, to whatever its next Route or
Request-URI named. A forged request could therefore reach an arbitrary host
and skip the number rules and pools.

**Decision (partial):** a request is relayed only when its next hop is a
configured pool member or an address inside a peer's allow list. Anything else
is answered `403 Forbidden` and logged as `refused in-dialog request to unknown
destination`. Members are matched by their configured host:port (no DNS
lookup), so a member named by hostname matches only when the in-dialog next hop
uses that same name.

## Signed Record-Route (#47)

The destination check above cannot tell a genuine dialog from a forged one when
the forged request names a real pool member. So each Record-Route we add now
carries `rrsig=`: the first 16 bytes of HMAC-SHA256 (hex) over the dialog's
Call-ID and the member's address (lower-cased). `popRoutes` collects the
signatures of our popped Routes, and an in-dialog request is relayed only when
every one of them verifies:

- **Next hop is a pool member:** the signature must name that member.
- **Next hop is a peer address:** the signature may name any member, since the
  dialog went to one of them.
- **Any other next hop, or a missing or wrong signature:** refused `403`.

Member names match case-insensitively, so `PBX.example:5060` and
`pbx.example:5060` are the same member.

**Key:** `CALLSTORK_RECORD_ROUTE_SECRET`. Set the same value on every instance.
If it is unset, the leaf uses a random key for its process and logs a warning.

**Rollout:**

- Set the secret before deploying. Without it, a restart changes the key and
  every call that is up loses its mid-call routing (in-dialog requests get 403
  until it ends). The wire test `leaf_restart_with_call_up` exists to catch that.
- Deploy off-peak. Calls set up before the deploy carry Routes with no signature,
  so their mid-call requests get 403 on the new binary.

**Caveat (peer prefixes):** a signature proves a Route came from us, but when the
next hop is a peer address it does not bind that address. A broad peer `allow`
prefix therefore lets a genuine in-dialog request be aimed at any host inside
it. Keep peer `allow` lists as narrow as the carrier allows.

Tests: `TestDialogRouteChecksDestination`, `TestRouteSigBindsCallIDMemberAndKey`,
`TestBuildRecordRouteIsSignedForTheMember`, `TestDialogRouteMemberNameIgnoresCase`
and `TestRecordRouteKeyFromEnvOrRandom` in `internal/proxy/`. Wire test:
`tests/scenarios/forged_in_dialog_reinvite.json` (fails on the unsigned build,
passes now). `tests/run_leaf_suite.sh` sets a secret for each run so restarts
keep the key.
