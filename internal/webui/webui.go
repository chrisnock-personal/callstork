// Package webui serves the first, read-only slice of the CallStork web UI:
// one JSON endpoint for the running config and live state, plus a small page
// that renders it. Editing, history and roles come in later slices.
package webui

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/chrisnock-personal/callstork/internal/proxy"
)

// New builds the web UI handler. A token is required: the UI shows config
// details and must never be exposed without authentication.
func New(snapshot func() proxy.Snapshot, token string) (http.Handler, error) {
	if snapshot == nil {
		return nil, errors.New("webui: no snapshot function")
	}
	if token == "" {
		return nil, errors.New("webui: empty token")
	}
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snapshot()); err != nil {
			http.Error(w, "encoding snapshot", http.StatusInternalServerError)
		}
	})
	mux := http.NewServeMux()
	// Only the JSON API needs the token. The page is static and holds no
	// secrets; it asks the user for the token and sends it to the API.
	mux.Handle("/api/v1/", &auth{next: api, token: token})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(page))
	})
	return securityHeaders(mux), nil
}

// securityHeaders sets a restrictive policy on every response: the page may
// only run its own inline script and style, and never be framed or leak
// the referrer.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

type auth struct {
	next  http.Handler
	token string
}

func (a *auth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(got) <= len(prefix) || got[:len(prefix)] != prefix ||
		subtle.ConstantTimeCompare([]byte(got[len(prefix):]), []byte(a.token)) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	a.next.ServeHTTP(w, r)
}

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CallStork — running config</title>
<style>
body{font:15px/1.45 system-ui,sans-serif;margin:0;padding:16px;background:#f6f4ef;color:#1f2228}
main{max-width:1100px;margin:auto}h1{font-size:24px}h2{font-size:18px;margin-top:28px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #d6d0c4}
code{font-family:ui-monospace,monospace}.up{color:#256b46}.down{color:#9d2f2f}.muted{color:#646a75}
input{padding:7px;font:inherit;width:280px}button{padding:7px 12px;font:inherit}pre{overflow:auto}
</style></head><body><main>
<h1>CallStork — running config</h1>
<p class="muted">Read-only view. Set the bearer token from the server's token environment variable.</p>
<p><label for="token">Token</label> <input id="token" type="password" autocomplete="off"> <button id="load">Load</button></p>
<p id="error" class="down"></p>
<div id="view"></div>
</main><script>
const el = (tag, text) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; return n; };
function table(headers, rows) {
  const t = el('table'), head = el('thead'), hr = el('tr');
  headers.forEach(h => hr.appendChild(el('th', h))); head.appendChild(hr); t.appendChild(head);
  const body = el('tbody');
  rows.forEach(cells => { const tr = el('tr'); cells.forEach(c => tr.appendChild(el('td', c))); body.appendChild(tr); });
  t.appendChild(body); return t;
}
function show(s) {
  const v = document.getElementById('view'); v.replaceChildren();
  const sockets = [['peer', s.peer_socket.listen, s.peer_socket.advertise, s.peer_socket.transport],
                   ['lan', s.lan_socket.listen, s.lan_socket.advertise, s.lan_socket.transport]];
  v.appendChild(el('h2', 'Listeners')); v.appendChild(table(['side','listen','advertise','transport'], sockets));
  v.appendChild(el('h2', 'Peers'));
  v.appendChild(table(['name','allow','match_field','registration'], s.peers.map(p =>
    [p.name, p.allow.join(', '), p.match_to_user ? 'to_user' : 'request_uri_user',
     p.registration ? p.registration.registrar + ' (' + p.registration.state + ')' : '—'])));
  v.appendChild(el('h2', 'Rules in order'));
  v.appendChild(table(['#','name','number','to_host','from_user','pool','target'], s.rules.map((r,i) =>
    [i + 1, r.name, r.number || '—', r.to_host || '—', r.from_user || '—', r.pool || '—', r.target || '—'])));
  v.appendChild(el('h2', 'Pools'));
  s.pools.forEach(p => {
    v.appendChild(el('h3', p.name + ' — ' + p.strategy));
    v.appendChild(table(['member','health','calls','cool-down until'], p.members.map(m =>
      [m.uri, m.up ? 'up' : 'down', m.calls, m.cool_down_until || '—'])));
  });
  v.appendChild(el('h2', 'Registrations'));
  v.appendChild(table(['peer','registrar','state','expires','last error'], s.registrations.map(r =>
    [r.peer, r.registrar, r.state, r.expires || '—', r.last_error || '—'])));
}
document.getElementById('load').addEventListener('click', async () => {
  const err = document.getElementById('error'); err.textContent = '';
  const token = document.getElementById('token').value;
  sessionStorage.setItem('callstork-token', token);
  try {
    const res = await fetch('/api/v1/config', {headers: {Authorization: 'Bearer ' + token}});
    if (!res.ok) throw new Error('HTTP ' + res.status);
    show(await res.json());
  } catch (e) { err.textContent = String(e); }
});
const saved = sessionStorage.getItem('callstork-token');
if (saved) { document.getElementById('token').value = saved; document.getElementById('load').click(); }
</script></body></html>
`
