# Web UI (read-only first slice)

Issue #14's first slice is a read-only view of the running leaf. It is disabled
by default: no HTTP port is opened unless `run` is given `--web-listen`.

## Start it

```sh
export CALLSTORK_UI_TOKEN='a-long-random-token'
callstork run --web-listen 127.0.0.1:8080 /etc/callstork/config.yaml
```

`--web-token-env NAME` uses another environment variable instead. `run` refuses
to start the UI when that variable is empty. Prefer a loopback address. The UI has no TLS of its own, so
the token travels in clear on any network it is exposed to. If it must be
reachable from another host, put a TLS proxy in front of it first, and keep the
token out of URLs and logs.

Open `http://127.0.0.1:8080/` and paste the token into the page. The page keeps
it in `sessionStorage` for the tab and sends it as `Authorization: Bearer`.

## API

- `GET /api/v1/config` — running listeners, peers (allowed sources and binding
  state), rules in order, pools with per-member health and answered-call counts,
  and registration state.

The API returns `Cache-Control: no-store` and requires the bearer token. The
page itself (`GET /`) is static, holds no config or secrets, and loads without
a token; it sends the token only to the API. Every response carries
`Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy:
no-referrer` and `X-Content-Type-Options: nosniff`.

Secrets are never returned: a registration shows only `password_env`, the name
of the environment variable the process reads, not its value. The JSON also
leaves out `last_error` details that carry credentials, as the registration
status does today.

## Not in this slice

Editing, draft validation, apply/reload, config history and rollback, recent
calls and ladders, sign-in roles, and the other routes in
`docs/mockups/callstork-web-ui.html` are still to do. The page is a live view of
the current config, not the full mock-up.
