# Web UI (issue #14, third slice)

The web UI is disabled by default: no HTTP port is opened unless `run` is given
`--web-listen`. The first slice views the running config; the second adds draft
validation and config editing with a separate editor token; this one adds the
recent-calls table and a ladder view.

## Start it

```sh
export CALLSTORK_UI_TOKEN='a-long-random-view-token'
export CALLSTORK_UI_EDITOR_TOKEN='a-different-long-random-token'
callstork run --web-listen 127.0.0.1:8080 /etc/callstork/config.yaml
```

`--web-token-env NAME` and `--web-editor-token-env NAME` use other environment
variables. `run` refuses to start if the view token is empty. If the editor
token is empty, editing stays disabled and only the read routes answer; a
single token cannot view and edit. Prefer a loopback address: the UI has no TLS
of its own, so both tokens travel in clear on any network they cross. If the UI
must be reachable from another host, put a TLS proxy in front of it first, and
keep the tokens out of URLs and logs.

Open `http://127.0.0.1:8080/` and paste the tokens into the page. It keeps them
in `sessionStorage` for the tab and sends them as `Authorization: Bearer`.

## API

Read routes accept either token. Only the editor token shows numbers in full:
with the view token, every run of four or more digits shows its last three. That
covers the config source (ports included), diffs, apply history, the number
preview and calls; in the running view and the calls, host and port stay
readable. `PUT` refuses a draft that still holds masked numbers.

- `GET /api/v1/config` — running listeners, peers (allowed sources and binding
  state), rules in order, pools with per-member health and answered-call counts,
  and registration state.
- `GET /api/v1/config/source` — the path and current YAML of the config file.
- `POST /api/v1/config/validate` — raw YAML body; returns `{ "ok": bool,
  "diagnostics": [...] }` using the same parser and checks as `callstork check`.
  Nothing is written. Warnings are reported with `ok: true`.
- `GET /api/v1/config/history` — the last 20 Apply attempts in this process.
- `GET /api/v1/config/versions` — the saved versions, newest first: number,
  time, how it was saved, lines added and removed against the one before, and
  whether it is the one in the config file.
- `GET /api/v1/config/versions/{version}/diff` — a line diff against the saved
  version before it, with three lines of context.
- `POST /api/v1/test/number` — JSON `{ "peer": "name", "number": "digits" }`.
  A packet-free dry run of the saved config file, the same as `callstork test`:
  the normalised number, the rule that matched, the pool, the strategy, the
  members, and every rule in order with the reasons it did not match. Nothing
  is sent and nothing is changed. Viewers get the digits masked (every run of
  four or more digits shows only its last three); editors get them in full.
  Bad JSON or a missing field is 400, an unknown peer or a config that cannot
  be loaded is 422.
- `GET /api/v1/calls` — the last 50 calls that matched a rule, newest first:
  caller, number, rule, peer, result, setup time, and the members tried with
  each attempt's outcome and timing. Ladders are left out of this list.
- `GET /api/v1/calls/{id}/ladder` — one stored call including its ladder. Each
  row is a SIP request or response between the caller, the leaf and a member,
  with the offset in milliseconds from the INVITE. Message bodies and headers
  are not stored, so no credentials or tags appear. An unknown or evicted
  Call-ID is 404.

The call store is in memory only and holds 50 calls; a restart clears it. A
call is recorded once its INVITE matches a rule, so refused and unroutable
INVITEs do not appear. The ladder is filled from the messages the proxy
handles: INVITE, provisional and final responses, ACK and in-dialog requests.
It is a structured summary, not a byte-for-byte wire trace.

A call's `result` is what its caller got. When a member's final response was
relayed (or the call ended inside an attempt), it is the last attempt's
`outcome`:

| Result | Meaning |
|---|---|
| `answered` | A member answered and its 2xx was relayed. |
| `rejected` | A member's 3xx-6xx (busy, declined, not found) was relayed. |
| `cancelled` | The caller cancelled. This includes a member that answered just after the CANCEL; the leaf ACKs and BYEs that late 2xx. |
| `no_answer` | The member rang past the ringing timeout; the caller got 408. |
| `setup_timeout` | No ringing within the setup deadline; the caller got 503. |
| `timeout` | No response at all within the attempt timeout, and no failover; 408. |
| `transport_error` | The INVITE could not be sent, or got no final response; 503 or 408. |
| `late_answer` | A member answered after the caller already had another final response. Not relayed. |
| `failed` | The member's transaction ended without a final response reaching the leaf. |

Otherwise the call ended before or between attempts: `cancelled` (the caller
cancelled between attempts), `503` (every member failed over, or the setup
deadline passed), or a config problem (`bad target`, `bad target transport`,
`bad request_uri`, answered with 500). Each attempt's own `outcome` uses the
same words, plus `failover` for an attempt that moved on to the next member.

Write route (editor token only; a view token gets 403):

- `PUT /api/v1/config` — raw YAML body. The config is validated first; errors
  return 400 without touching the file. A valid config is written through a
  temp file in the same directory (preserving the file mode), then reloaded.
  If the reload refuses — for example because a listen address changed — the
  old file is restored, the reload is retried, and the response is 500 with the
  reason. The running leaf always keeps the last good config.

The API returns `Cache-Control: no-store` and requires a bearer token. The page
itself (`GET /`) is static, holds no config or secrets, and loads without a
token; it sends the tokens only to the API. Every response carries
`Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy:
no-referrer` and `X-Content-Type-Options: nosniff`. Request bodies are capped at
1 MiB.

- `POST /api/v1/config/rollback/{version}` (editor token only) — validates the
  saved YAML, then writes and reloads it the same way as `PUT`. History is not
  edited: the restored content becomes a new version.

## Saved versions

After each accepted Apply or roll back, the config is saved in a directory
beside the config file, named after it with `.versions` added (mode 0700, files
0600). The first time, the config that was there before is saved too, and so is
any edit made by hand since the last save, at the next Apply. A refused reload
saves nothing. The newest 200 versions are kept; there is no age limit. The
copies hold the same text as the config file, so protect and back them up the
same way. If a copy cannot be saved, the Apply still counts and the reply has a
`warning`.

Secrets are never returned: a registration shows only `password_env`, the name
of the environment variable the process reads, not its value. The snapshot
also leaves out `last_error` details that carry credentials. The source and
history routes only show config text and diagnostics; they never expose an
environment variable's value.

## What Apply can and cannot change

Reload is the same path as SIGHUP: rules, peers, pools and registrations are
swapped in; calls in progress finish with the old runtime. Sockets cannot
change without a restart, and a reload that tries to is refused and rolled
back. Apply is serialized against SIGHUP so a reload never reads a file
mid-replace. The list of recent applies (including refused ones) is in memory only;
saved versions stay on disk. Neither records who made a change.

## Browser tests

`tests/browser/` builds the binary, starts it on loopback with a made-up config,
and drives the page in Chromium: tokens, every list, a call and its ladder,
checking and applying a draft, the apply history, and saved versions with diff
and roll back. It fails on unexpected
console or page errors.

```sh
pip install pytest playwright && playwright install chromium
CALLSTORK_REQUIRE_BROWSER=1 python3 -m pytest tests/browser
```

Without `CALLSTORK_REQUIRE_BROWSER=1` a missing browser skips the tests.

## Not in this slice

A byte-for-byte SIP trace store (the ladder is built from what the proxy
handles), real sign-in and per-user roles, a file-based audit log, and the
remaining routes in `docs/mockups/callstork-web-ui.html` are still to do.
Bearer tokens identify the capability (view or edit), not a person.
