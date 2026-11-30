# Real carrier QA checklist (issue #12)

Everything so far has been tested against the harness and against a PBX on the
same LAN. This checklist is for the one thing those tests cannot prove: a real
peer sending calls to a leaf on a public address. **None of it has been run
yet** — this is the preparation, not a report of results.

## 1. Set up the trial

- [ ] Choose a cheap, cancellable IP-authenticated ITSP trunk with one or two
      DIDs, or a PBX on another network that will send direct INVITEs. Record
      the provider (anonymised in the final write-up) and the trial dates.
- [ ] Give the leaf a reachable address (static IP or DHCP reservation). Open
      the firewall only to the peer's signalling and media ranges; media still
      flows directly between the peer/PBX and the caller, so the leaf carries
      signalling only.
- [ ] Decide the NAT shape before the first call. Decision 1b in
      [`decisions.md`](decisions.md) is still open: use one `Record-Route` when
      both faces listen on the same address, or two in RFC 5658 order (LAN on
      top, peer-facing below) when they do not. Record which one was chosen and
      why; the reference can run either with `-A DOUBLE_RR`.
- [ ] Put the peer's real source address/range in `allow`. Set `match_field`
      to whichever of Request-URI or `To` actually carries the DID (do not
      guess from the lab config), and apply the provider's number format in
      `strip_plus` / `strip_leading_zero`.
- [ ] Point a rule at the DID format and use a real PBX as the pool member.
      Keep the lab-only rules out of the production config.

## 2. Capture what the peer actually sends

For each case save an anonymised INVITE and the leaf's outgoing INVITE, plus a
`tcpdump` capture if wire fidelity matters. Fill in:

| Field | Observed |
|---|---|
| Number carried in | Request-URI user / `To` user |
| DID format | `+44…`, `44…`, `0…`, other |
| Caller identity headers | `P-Asserted-Identity`, `Diversion`, other |
| Session timers / refreshes | `Session-Expires`, `Min-SE`, re-INVITE, UPDATE |
| Source IP/port, Via, Contact, `rport` | |
| User-Agent | |

Replace real numbers, addresses and account IDs with documentation ranges
before saving anything in the repo. Note duplicated packets separately: under
WSL2 with a bridged VMware PBX the same packet can arrive twice, which is a
network artefact, not a leaf bug (see the reference README).

## 3. Call cases

Run each case at least once; repeat after any config or timer change.

| Case | Expected |
|---|---|
| Answered | 200 relayed to the peer, RTP direct, BYE from either side reaches the other via `Record-Route` |
| Busy / unknown DID | 486 / 404 relayed, no failover, ACK absorbed |
| Unanswered, ringing past 8 s | local 503 at the setup deadline, current branch CANCELled, `Retry-After: 30` |
| Caller hangs up while ringing | CANCEL forwarded, 487, PBX channel gone |
| Caller hangs up after answer | BYE loose-routed, 200 back |
| PBX hangs up after answer | PBX BYE reaches the peer via `Record-Route` |
| One PBX stopped | serial failover after the 2 s attempt timeout, next member answers |
| Setup deadline with only 100 Trying | 503 at 8 s, no further failover |

- [ ] Record the observed time from the caller's INVITE to the first 18x, and
      the per-attempt timeout, against the configured 2 s / 8 s defaults
      (decision 8). If the peer re-INVITEs or sends UPDATE mid-call, note
      whether the leaf stays in the dialog path.
- [ ] Check that a late 2xx from an abandoned attempt is ACKed and BYEd by the
      leaf, not relayed to the caller.

## 4. Close the loop

- [ ] Feed any differences from the table above into `config/example.yaml`,
      the config contract, and `tests/scenarios/`; add a wire scenario for a
      provider-specific header or number format if one is missing.
- [ ] Update decision 1b (NAT / `Record-Route`) and decision 8 (timers) in
      [`decisions.md`](decisions.md) with the observed answer, and add an
      anonymised results section to
      [`reference/kamailio/README.md`](../reference/kamailio/README.md) or this
      file.
- [ ] Only then close issue #12. Until a real trunk has been exercised, the
      carrier-facing claim stays "lab-verified".
