# Web UI (issue #14, second slice)

The web UI is disabled by default: no HTTP port is opened unless `run` is given
`--web-listen`. The first slice views the running config; this one adds draft
validation and config editing with a separate editor token.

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

Read routes accept either token:

- `GET /api/v1/config` — running listeners, peers (allowed sources and binding
  state), rules in order, pools with per-member health and answered-call counts,
  and registration state.
- `GET /api/v1/config/source` — the path and current YAML of the config file.
- `POST /api/v1/config/validate` — raw YAML body; returns `{ "ok": bool,
  "diagnostics": [...] }` using the same parser and checks as `callstork check`.
  Nothing is written. Warnings are reported with `ok: true`.
- `GET /api/v1/config/history` — the last 20 Apply attempts in this process.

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
mid-replace. History is in memory only: a restart clears it, and there is no
long-term record of who changed what.

## Not in this slice

Recent calls and ladders, real sign-in and per-user roles, a file-based audit
log, and the remaining routes in `docs/mockups/callstork-web-ui.html` are still
to do. Bearer tokens identify the capability (view or edit), not a person.
