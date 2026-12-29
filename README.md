# CallStork

**Status:** Phase 1, in progress. The `callstork` Go program (`check`, `test`, `run`) is built and runs the same wire scenarios as the Kamailio reference, which stays as the reference and fallback.

The source-of-truth design spec is not published; references such as "spec §9"
point into it. The behaviour it requires is captured here by the config
contract, the reference config and the wire scenarios.
Decisions made so far: [`docs/decisions.md`](docs/decisions.md).
Stack probe: [`docs/stack-probe.md`](docs/stack-probe.md).
Optional web UI for viewing and editing the config, with recent calls and a
ladder view: [`docs/web-ui.md`](docs/web-ui.md). The UI is plain HTTP and carries
its bearer tokens, so bind it to `127.0.0.1` or a trusted network; a warning is logged otherwise.

CallStork is a carrier-facing (more generally, *peer-facing*) inbound SIP dispatcher:
it matches the dialled number, applies ordered rules and rewrites, and distributes
each call to one member of a pool of PBXs. It is a transaction-stateful proxy, not
a B2BUA: `From`/`To` and SDP are left alone, and `Record-Route` keeps it in the
signalling path without requiring dialog-state lookup.

Carrier-facing QA is still outstanding; the preparation and call-case checklist
is [`docs/carrier-qa.md`](docs/carrier-qa.md).

The project was called SIP Leaf while it was being designed. Its docs, tests
and reference config still call the dispatcher role "the leaf": the peer-facing
leaf in front of the PBXs.

## Scope correction from the design review

The first source is **not assumed to be a carrier**. It can be an ITSP, another
PBX, or a SIP endpoint sending a direct INVITE. Consequently the config calls
these `peers` rather than `carriers`; each peer has an `allow` list and a
`match_field` (`request_uri_user` or `to_user`). Registration-based trunks remain
optional per peer and are deferred until a real trunk needs them.

## Repository layout

```
config/
  example.yaml          intended YAML contract for the future product
  address.list          peer allowlist (Kamailio permissions format)
  dispatcher.list       pool members (Kamailio dispatcher format)
reference/kamailio/
  kamailio.cfg          reference implementation of the same behaviour
  README.md             how to run and validate it
tests/
  sipfixture.py         minimal SIP UAC/UAS and verbatim trace writer
  run_scenario.py       scenario runner (UAC + fake PBXs)
  run_ref_suite.sh      run all scenarios against a fresh Kamailio reference
  scenarios/*.json      named wire scenarios from spec §9
  test_fixture.py       unit tests for parsing/message building
  real_pbx.py           one real call through the leaf to a real PBX
  run_real_pbx.sh       the seven real-PBX cases (real_pbx_cases.json)
  tools/ladder.py       draw a call from a tcpdump capture
traces/
  kamailio/             captured traces, single Record-Route
  kamailio-double/      captured traces, RFC 5658 double Record-Route
docs/
  decisions.md          decisions and open questions
  stack-probe.md        Go/sipgo vs Rust/rvoip-sip evaluation
  real-pbx.md           testing against a real PBX (FreePBX/Asterisk setup)
  probes/sipgo-compile/ compile-only sipgo API check (not product code)
```

## What exists today

- A Kamailio reference config covering matching, dispatch, serial failover,
  `Record-Route`, loose routing, local responses and health probing.
- A config contract that `callstork check` and `callstork test` consume.
- A stdlib-only Python harness that stands up two controllable fake PBX UASs
  and a UAC, captures verbatim, timestamped SIP traces, and asserts the observable outcome of a scenario, including the
  Request-URI every fake PBX receives.
- Captured reference traces for the 32 wire scenarios the Kamailio reference
  runs (of 37 in `tests/scenarios/`; 4 `product_only` and 1 `leaf_only` are
  skipped there), in both `Record-Route` modes (`traces/`; the two-header mode
  has 31, with no trace for `late_2xx_after_deadline_503`), plus a compile-only `sipgo` API probe documenting the stack
  decision (`docs/probes/sipgo-compile/`).

## The `callstork` program (Phase 1, in progress)

`callstork check` validates a config file without sending any SIP: schema and
types, peers and CIDRs, regexes and their capture groups, rules that an earlier
rule shadows, actions, pools and timers, header edits and template variables.
Every problem is reported as `file:line:column: severity: message`.

`callstork run` supports all four pool strategies (`first-available`,
`least-calls`, `round-robin` and `weighted`). With `health.passive`, a member
that fails a real call by transport error, timeout or 5xx is skipped for
`cool_down` without waiting for an OPTIONS probe; `health.accept` chooses which
OPTIONS replies count as up. `rewrite.remove_headers` strips named headers, and
the optional `match.to_host` / `match.from_user` terms and named `match_field`
are matched by the product. These product-only features have wire scenarios
marked `product_only`; the Kamailio reference suite skips them.

```sh
go build -o callstork ./cmd/callstork          # Go 1.26
./callstork check config/example.yaml          # 0 error(s), 0 warning(s)
./callstork check --json --strict my.yaml      # JSON; warnings fail too
```

Exit status: 0 with no errors (warnings allowed), 1 with errors (or warnings
under `--strict`), 2 when the file can't be read.

`callstork run` is the proxy itself (#6): peers, rules, pools with
least-calls or first-available and OPTIONS health checks, serial failover with
the 2 s attempt timer and the 8 s setup deadline, Record-Route (one header, or
the RFC 5658 pair when the two sides use different sockets), loose routing of
in-dialog requests, CANCEL, and the 483/513 guards. SIGHUP reloads the config
without dropping calls; `--trace` logs every SIP message. That includes the
Digest `Authorization` header (username and response hash, not the password),
so keep trace logs local and short-lived. When a listen address is `0.0.0.0`,
set `advertise` to the IP to put in Via and Record-Route.

Each `listen` socket has a `transport`: `udp` (the default), `tcp` or `tls`.
TLS sockets also need `cert_file` and `key_file`; sipgo holds one TLS config
per User-Agent, so two TLS sockets must use the same certificate pair. A
transport change between the peer and LAN socket forces the RFC 5658 pair, and
every Record-Route URI names its hop's transport. Pool members and fixed
targets select their transport with `;transport=udp|tcp|tls` or the `sips:`
scheme (equivalent to TLS); IPv6 literals use brackets, e.g.
`'sip:[::1]:5071;transport=tcp'`. TCP and TLS connections are reused, with
RFC 5626 double-CRLF keep-alives on idle connections; a transport error fails
the member over immediately. Changing a listen address, transport or TLS files
needs a restart and is rejected on reload.

A peer may carry a `register:` block for a carrier that delivers calls only to
a registered account: `registrar`, `username`, `password_env`, `expires`, and
optionally `outbound_proxy` and `contact_user`. The password is read from the
named environment variable at run time and never stored in the config. The
binding refreshes at 75% of the granted expiry, retries failures with
exponential backoff (1 s → 60 s), and starts again after a restart or SIGHUP
reload. Digest auth supports MD5, MD5-sess, SHA-256 and SHA-256-sess with
`qop=auth`, and 401/407 challenges. `check --json` and the `test` dry run show
each binding's state; `run` logs every state change with structured fields
(`metric=callstork_registration_state`, peer, state, error) for log-based
metrics. No secret is logged in normal operation; `--trace` is the exception
(see above). The registrar's IP is an implicit allowed source for that peer,
so use `match_field: to_user` for calls it delivers.

```sh
./callstork run tests/leaf-lab.yaml          # the lab config the wire tests use
LEAF_MODE=double tests/run_leaf_suite.sh     # every scenario against the binary
```

`callstork test` shows what a config does without a real PBX. With a number it
is a packet-free dry run: it names the peer and normalised number, explains
every rule in file order (including why earlier and later ones did not win),
and prints the rewritten Request-URI, pool and member order. `--numbers` runs
a side file of `number → expected rule / Request-URI` cases, for CI. With
`--scenarios` it starts a fresh leaf for each JSON wire scenario and reports
PASS/FAIL/SKIP; the Python harness supplies the fake caller and PBXs, and the
restart/reload hooks are wired up.

```sh
./callstork test --peer lab-uac config/example.yaml 447700900999
./callstork test --numbers tests/numbers.yaml config/example.yaml
./callstork test --scenarios tests/scenarios tests/leaf-lab.yaml
./callstork test --scenarios tests/scenarios --lan-port 6061 \
  --out out/test-double tests/leaf-lab.yaml   # RFC 5658 pair
./callstork test --scenarios tests/scenarios-transport \
  --out out/test-tcp tests/leaf-lab-transport.yaml
./callstork test --scenarios tests/scenarios-ipv6 \
  --out out/test-ipv6 tests/leaf-lab-ipv6.yaml
./callstork test --scenarios tests/scenarios-ipv6-tcp \
  --out out/test-ipv6-tcp tests/leaf-lab-ipv6-tcp.yaml
```

Without a local Go:
`podman run --rm -v "$PWD:/src:Z" -w /src golang:1.26-alpine go test ./...`.

## Metrics

`callstork run --metrics-listen 127.0.0.1:9100 config.yaml` serves Prometheus
metrics at `/metrics`. It is off unless the option is given and has no token, so
bind it to localhost or a monitoring network.

| Metric | Labels |
| --- | --- |
| `callstork_member_up`, `callstork_member_calls` | `pool`, `member` |
| `callstork_registration_state` (0 or 1) | `peer`, `state` |
| `callstork_calls_total` | `rule`, `result` |
| `callstork_failovers_total` | `pool`, `member`, `reason` |
| `callstork_setup_seconds` (histogram) | none |

Labels are configured names and fixed words only, never numbers or call IDs.
Counters survive a config reload and start at zero after a restart.

## Quick start

Run the parser/message unit tests:

```sh
python3 -m unittest discover -s tests -v
```

Run the reference suite (32 scenarios; product-only and leaf-only ones are skipped) against the Kamailio reference (a throwaway
container per scenario, ports 6060/6061):

```sh
REF_MODE=single tests/run_ref_suite.sh out/kamailio
REF_MODE=double tests/run_ref_suite.sh out/kamailio-double
```

Both modes pass all scenarios; the committed traces are in `traces/kamailio/`
and `traces/kamailio-double/`. To run one scenario against an already running
leaf:

```sh
python3 tests/run_scenario.py \
  --leaf 127.0.0.1:6060 \
  --scenario tests/scenarios/happy_path.json \
  --out out/kamailio
```

The trace is written to `out/kamailio/happy_path.sip.txt`. Each message is
preceded by a header line:

```
=== +123 ms (unix 1764000000123) SEND udp 127.0.0.1:xxxx -> 127.0.0.1:5060 len=321 redacted=yes
INVITE ...
```

See [`tests/README.md`](tests/README.md) for the fake PBX behaviours and how to
compare traces against Kamailio and, later, the built leaf.

## In-dialog routing and the signing secret

Mid-call requests (BYE, re-INVITE, in-dialog OPTIONS) are relayed only when
their Record-Route is signed for the member they go to. Set
`CALLSTORK_RECORD_ROUTE_SECRET` to the same value on every instance, or a
restart drops the routing of calls that are up. Details, rollout steps and the
peer-prefix caveat are in [`docs/decisions.md`](docs/decisions.md#signed-record-route-47).

## Phase 0 exit criteria

- [x] Decisions recorded, including the source-agnostic peer change.
- [x] Kamailio reference config and data files written.
- [x] Stack probe completed (recommendation: Go + `sipgo`; see docs).
- [x] First wire scenarios runnable against the reference.
- [x] Reference config syntax checked with Kamailio 6.1 in a throwaway container
  (both single and `-A DOUBLE_RR` modes).
- [x] Kamailio reference started and baseline traces captured for all 24 §9
  scenarios, in single and double `Record-Route` modes.
- [x] Review fixes (2026-11-25): timeout failovers kept the caller's original
  Request-URI (`$var` lost in `failure_route`; now `$avp`), the `test-line`
  rule was shadowed by the broad DID rule, and the `lab-failover` rewrite had
  no capture group. The harness now checks every Request-URI a PBX receives.
- [x] Timer fixes (2026-11-25): ringing calls were cut off with 408 after 8 s,
  and the 8 s setup deadline was per attempt (a member sending 100 then going
  quiet was failed over at 8 s instead of a 503). Timers now follow spec §6.3.
  The harness now restarts/reloads the reference for real (SKIP without a
  hook), checks in-dialog outcomes, and ACKs non-2xx finals (it never did).
- [x] Divergences between config contract and reference config reconciled (the
  lab-only `lab-failover` rule and deterministic set 2 are documented in both;
  remaining product-side gaps are listed in `reference/kamailio/README.md`).

Phase 0 is complete. Phase 1, the Go/`sipgo` product binary with its `check`,
`test` and `run` commands, is in progress (see *The `callstork` program* above).
