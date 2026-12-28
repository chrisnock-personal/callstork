# Kamailio reference

This config is the executable version of `config/example.yaml`. It is the
behavioural baseline for the wire tests: if the future binary disagrees with
these traces, the binary (or the test, or the config contract) is wrong.

## Run

Run it natively or in a container with the repo mounted, from the repository
root:

```sh
kamailio -f reference/kamailio/kamailio.cfg -DD -E -e
```

Syntax was checked with Kamailio 6.1 (`kamailio -c`, also with
`-A DOUBLE_RR`) using the `ghcr.io/kamailio/kamailio-ci` image. All 31
scenarios (24 from §9, seven added since) pass in both modes; the traces are in `traces/kamailio/` and
`traces/kamailio-double/`. No service is left running.

It listens by default on:

- `udp:127.0.0.1:5060` — peer-facing (UAC) socket
- `udp:127.0.0.1:5061` — LAN/PBX-facing socket

The container examples override both ports (6060/6061), so they don't clash
with a SIP service already on 5060:

```sh
podman run --rm --network=host \
  -v "$PWD:/repo:ro,Z" ghcr.io/kamailio/kamailio-ci:6.1.6 \
  -f /repo/reference/kamailio/kamailio.cfg -w /repo/reference/kamailio \
  -A PEER_PORT=6060 -A LAN_PORT=6061 -e
```

The image entrypoint is already `kamailio -DD -E`; do not wrap the command in
`sh -c` or repeat those flags.

To exercise the RFC 5658 double `Record-Route` mode, add `-A DOUBLE_RR`. In that
mode two headers are inserted: top = LAN/outgoing, second = peer-facing. The UAC
stores the route set in reverse order, so its BYE carries `Route: peer` then
`Route: LAN`. A single network uses `-A DOUBLE_RR` omitted and one header.

The config reads data files relative to its own directory:

- `../../config/address.list` — peer allowlist. Group 1 means the DID is in
  `Request-URI` user; group 2 means it is in `To` user.
- `../../config/dispatcher.list` — pool members: set 1 uses dispatcher
  algorithm 10 (least-calls) with `duid`; set 2 is a deterministic lab pool
  using algorithm 8 (priority order) so traces always try PBX A before PBX B.
  Both sets use OPTIONS probing.

All four are overridable with `-A`, e.g. `-A PEER_ADDR=192.0.2.5`. For
`DOUBLE_RR`, also set `LAN_ADDR_STR` to the quoted LAN address
(`-A 'LAN_ADDR_STR="192.0.2.5"'`); the peer-side header uses the address and
port the INVITE arrived on. `force_rport=yes` answers from the source
address/port, which keeps the fake UAC behind NAT-style source ports happy.

## Behaviour

- Max-Forwards is capped at 70 (`483`); UDP messages over 1300 bytes get `513`.
- Peer source address must be in `address.list` (`403` otherwise).
- Leading `+` is stripped; leading zero is not (matches `defaults` in YAML).
- Rules are evaluated in order:
  1. `447700900999` → the lab-only `lab-failover` rule: rewrite to
     `07700900999`, pool `lab-failover` (dispatcher set 2, deterministic A→B
     order), add `X-Inbound-Rule: lab-failover`.
  2. `447700900123` → fixed target `sip:127.0.0.1:5072` (test-line rule).
  3. `^44\d{10}$` → rewrite to `0` + the ten digits, pool `dids` (dispatcher
     set 1), add `X-Inbound-Rule: inbound-dids`. The two exact-number rules
     must precede it because it matches their numbers too.
  4. anything else → local `404`.
- The rewritten user, rule name and header flag are kept in `$avp`s, not
  `$var`s, because `failure_route` needs them and may run in a different
  process (the timer process, for a timeout). `$var` is per-process; using it
  sent timeout failovers to the next member with the caller's original
  Request-URI.
- `From` and `To` are never rewritten. The `Request-URI` user is rewritten; the
  selected member provides host and port.
- Timers follow spec §6.3. Each attempt gets 2 s for any response at all; a
  100 Trying stops that timer. The 8 s setup deadline runs from the caller's
  INVITE across all attempts until the first 18x: when it passes, the current
  attempt is CANCELled and the caller gets a local 503, with no further
  failover. After an 18x the branch may ring for up to 3 min (Timer C). This is
  done per attempt with `t_set_fr()` from the time left on the deadline
  (`route[ATTEMPT_TIMERS]`, `route[DEADLINE]`, `onreply_route[LOAD]`).
- Serial failover happens on 5xx, 408, timeout and transport failure **only if
  the caller has not seen 180/183**; a 5xx after ringing is relayed. All other
  final responses (including 486/488) go straight back to the caller. Exhausted
  branches produce local `503`.
- INVITEs get `100 Trying` automatically. CANCEL and ACK for local non-2xx
  responses are absorbed by tm; 2xx ACKs without a Route set are forwarded.
- Every local `503` (no healthy member, all members failed, setup deadline
  passed) carries `Retry-After: 30` (`RETRY_AFTER`).
- A late 2xx on an attempt the leaf has given up on is never relayed (spec
  §6.4): the caller would get a second, unwanted dialog. The leaf sends that
  PBX an ACK and a BYE itself (`route[KILL_LATE_2XX]`, `t_uac_send`).

  Two places catch it. While the call's transaction is alive, `onreply_route`
  checks the reply's branch against the live attempt (`$avp(cur_branch)`), a
  caller CANCEL, or a local 503 already sent (`$avp(final_sent)`: neither
  `$T_reply_code`, which is the reply's own code there, nor `t_is_canceled()`,
  which ignores the leaf's own CANCEL, can tell).

  Once tm has finished with the transaction it no longer matches the reply
  ("late reply ... terminated phase") and the core would forward it along the
  `Via`, so `reply_route` checks an `htable` entry per Call-ID: `pending` until
  a 2xx is relayed, then that 2xx's To tag. A matching To tag is a
  retransmission of the winning 2xx and is relayed (RFC 6026); anything else is
  ACKed and BYEd. With no entry (expired after 5 min, or the leaf restarted)
  the reply is relayed as before, so a restart can't hang up a good call.
- In-dialog BYE/re-INVITE/OPTIONS are loose-routed. `ds_load_update()` on BYE
  and on 2xx keeps least-calls counters from drifting.

## Validate with the harness

The harness fakes the UAC and both PBXs, so no real PBX is needed. Run the whole
suite against a freshly started reference for each scenario:

```sh
REF_MODE=single tests/run_ref_suite.sh out/kamailio
REF_MODE=double tests/run_ref_suite.sh out/kamailio-double
```

The script starts a throwaway Kamailio container per scenario, uses ports
6060/6061, passes the expected `Record-Route` count (1 or 2), and removes the
container on exit. A fresh process per scenario matters: the fake PBXs exist
only while a scenario runs, and OPTIONS probing marks them down between runs,
after which a reused Kamailio replies 478/503 instead of dispatching.

For a single scenario against an already running leaf:

```sh
python3 tests/run_scenario.py \
  --leaf 127.0.0.1:6060 \
  --scenario tests/scenarios/happy_path.json \
  --out out/kamailio
```

Each run writes `out/kamailio/<scenario>.sip.txt`: timestamped SEND/RECV lines
followed by verbatim SIP messages, plus a JSON summary of the observed outcome. Compare
this trace with a `tcpdump` capture if wire fidelity matters:

```sh
sudo tcpdump -ni lo 'udp port 6060 or udp port 6061 or udp port 5071 or udp port 5072' -w out/kamailio/capture.pcap
```

## Not yet checked against a real carrier

A PBX on the same LAN is not the same as a public SIP peer. The preparation
and call-case checklist for issue #12 is in
[`docs/carrier-qa.md`](../../docs/carrier-qa.md); nothing there has been run
yet.

## Checked against a real PBX (2026-11-25)

To repeat this against your own PBX, follow [`docs/real-pbx.md`](../../docs/real-pbx.md)
(`tests/run_real_pbx.sh`).

The reference was run on a LAN address (`-A PEER_ADDR=… -A LAN_ADDR=…`) with a
FreePBX 17 / Asterisk 22 box as the pool member, a test caller sending a real
SDP offer, and a dialplan context with one number per behaviour. All of these
passed, twice:

| Case | Result |
|---|---|
| ring 2 s, answer, PBX hangs up | 180 relayed, 200, PBX's BYE reached the caller via `Record-Route` |
| answer, caller hangs up | BYE loose-routed to the PBX, 200 back |
| busy / unknown number | 486 / 404 relayed, no failover, ACK absorbed |
| dead first member (unroutable address), then the PBX | failover after the 2 s attempt timeout, call answered |
| CANCEL while ringing | 487, PBX channel gone |
| PBX sends only 100 Trying | 503 at 8 s, PBX attempt CANCELled |

RTP flowed directly between the PBX and the caller in every answered case; the
leaf only carried signalling.

Two things to know when pointing it at FreePBX:

- FreePBX's PJSIP `endpoint_identifier_order` is `ip,username,anonymous,header`,
  and with anonymous inbound SIP allowed the `anonymous` endpoint claims the
  call before a `match_header` identify is consulted (the call lands in
  `from-trunk` as `s`). Identify the leaf by IP, or by IP and port
  (`match=<leaf-ip>:<port>`) if other SIP traffic comes from the same host.
- If the leaf runs in WSL2 with mirrored networking and the PBX is a VMware
  bridged VM on the same Windows host, every packet from WSL to the VM can
  arrive twice. SIP treats the copies as retransmissions (the PBX answers twice
  and the leaf may relay a duplicate final at once), so calls still work, but
  duplicate counts in traces come from the network, not the leaf.

## Known reference-only deviations (reconciled in the product)

These are not bugs in the reference config: they are features the product
implements and the Kamailio reference deliberately does not. The wire scenarios
that need them are marked `product_only` and `run_ref_suite.sh` skips them.

- The per-peer `match_field` is encoded in the address-list group id
  (1 = Request-URI user, 2 = To), not as a named field. The product reads
  `match_field: request_uri_user | to_user` directly.
- Health `accept: [200]` is implicit: dispatcher treats any final OPTIONS reply
  as up unless configured otherwise. The product applies the configured accept
  set.
- `rewrite.remove_headers` and PAI policy are not implemented; v1 does not
  rewrite caller ID anyway. The product strips the named headers it is given.
- Dispatcher implements only `first-available` (algorithm 8) and `least-calls`
  (algorithm 10); the product also implements `round-robin` and `weighted`.
- The reference failure route does not call `ds_mark_dst()`, so a 5xx, timeout
  or transport failure does not take a member out of service before the next
  probe. The product's `health.passive` does, for `cool_down`.
- The reference rules do not use the optional `to_host` / `from_user` terms; the
  product matcher applies them whenever they are present.

## Known differences from the product's traces

`tests/tools/trace_diff.py` compares the leaf's traces with these reference
traces (see `tests/README.md`). Every scenario the two suites share either
matches or has its difference listed in `tests/trace_diff_single.json` /
`tests/trace_diff_double.json`. Grouped by cause, the accepted differences are:

- **Non-2xx ACK** (`all_members_fail_503`, `failover_5xx`,
  `reply_486_no_failover`, `ring_then_5xx_no_failover`): the transaction ACK is
  generated inside sipgo (`sip/request.go`, `newAckRequestNon2xx`), which copies
  every Via header of the request instead of only the top one, adds the
  caller's Contact, and uses a hardcoded `Max-Forwards: 70`. The reference ACKs
  with one Via and the INVITE's 69. The branch is correct, so the PBX matches
  the ACK; changing this means replacing sipgo's transaction ACK.
- **Local 487** (`cancel_between_attempts`, `cancel_during_ringing`,
  `late_2xx_abandoned_branch`, `late_2xx_while_ringing`, and the ordering in
  `cancel_before_provisional`): sipgo's server transaction answers the caller's
  CANCEL itself (200, then a local 487 and ACK) and the leaf forwards the CANCEL
  to the PBX afterwards. Kamailio forwards the CANCEL first and relays the PBX's
  487, which also echoes the Record-Route the local one has no reason to carry.
  The CSeq, tags and status are right; the caller is simply told earlier.
- **Teardown order** (`deadline_across_attempts`, `late_2xx_after_deadline_503`,
  `trying_then_silent_deadline_503`): on the setup deadline the leaf CANCELs the
  live attempt and then answers the caller with 503; Kamailio answers first.
  The messages and their contents are the same.
- **100 Trying** (`no_match`, `non_2xx_ack_absorbed`, `reinvite`): the leaf
  sends 100 Trying for every out-of-dialog INVITE, including the ones it rejects
  itself with 404, and does not send one on an in-dialog re-INVITE; Kamailio
  does the opposite. 100 Trying is optional for a proxy, and the finals match.
- **Retransmission order** (`invite_retransmission_failover`): the leaf forwards
  a retransmitted INVITE after its own 100 Trying instead of before it. The same
  messages are sent.
- **Double Record-Route hops** (most scenarios in double mode): with two
  Record-Route headers the leaf handles an in-dialog request in one pass, since
  both addresses are its own sockets. The reference Kamailio sends the request
  to its second listener (6060 -> 6061) and processes it again, so its
  in-dialog request carries one more Via and a Max-Forwards one lower, and the
  PBX's response echoes the extra Via. Both are valid for a single process that
  is reachable at two addresses; the leaf avoids the extra hop.

The ordering entries in `cancel_before_provisional` and
`invite_retransmission_failover` are marked `may_match` in the baseline because
the two events come from different goroutines and can swap on a given run.
