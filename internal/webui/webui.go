// Package webui serves the CallStork web UI: a JSON view of the running
// config and live state, plus optional config editing. Reads need the viewer
// token; writes need a separate editor token, so a token shared for looking
// around can never change a running leaf.
package webui

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/chrisnock-personal/callstork/internal/config"
	"github.com/chrisnock-personal/callstork/internal/proxy"
	"github.com/chrisnock-personal/callstork/internal/testcmd"
)

const (
	maxConfigBytes  = 1 << 20 // YAML bodies are small; refuse oversized uploads.
	historyLimit    = 20
	maxPreviewBytes = 4 << 10
)

type previewRequest struct {
	Peer   string `json:"peer"`
	Number string `json:"number"`
}

// previewView is the reply of the number preview. Only these fields leave the server.
type previewView struct {
	Peer       string     `json:"peer"`
	Number     string     `json:"number"`
	Normalised string     `json:"normalised"`
	Rule       string     `json:"rule"`
	Pool       string     `json:"pool"`
	Strategy   string     `json:"strategy"`
	RequestURI string     `json:"request_uri"`
	Members    []string   `json:"members"`
	Rules      []ruleView `json:"rules"`
	Masked     bool       `json:"masked"`
}

type ruleView struct {
	Name    string   `json:"name"`
	Matched bool     `json:"matched"`
	Reasons []string `json:"reasons,omitempty"`
}

var digitRun = regexp.MustCompile(`[0-9]{4,}`)

// maskDigits hides all but the last three digits of every run of four or more digits.
func maskDigits(s string) string {
	return digitRun.ReplaceAllStringFunc(s, func(run string) string {
		return strings.Repeat("•", len(run)-3) + run[len(run)-3:]
	})
}

func previewOf(d *testcmd.Decision, mask bool) previewView {
	pick := func(s string) string {
		if mask {
			return maskDigits(s)
		}
		return s
	}
	v := previewView{
		Peer: d.Peer, Number: pick(d.Number), Normalised: pick(d.Normalised), Rule: d.Rule,
		Pool: d.Pool, Strategy: d.Strategy, RequestURI: pick(d.RequestURI), Masked: mask,
		Members: append([]string{}, d.Members...), Rules: []ruleView{},
	}
	for _, rt := range d.Rules {
		rv := ruleView{Name: rt.Name, Matched: rt.Matched}
		for _, reason := range rt.Reasons {
			rv.Reasons = append(rv.Reasons, pick(reason))
		}
		v.Rules = append(v.Rules, rv)
	}
	return v
}

// Options configures the handler. EditorToken is optional: with it unset the
// UI is read-only. Path is the config file shown and replaced by Apply; Reload
// re-reads that file and swaps it into the running proxy.
type Options struct {
	Snapshot    func() proxy.Snapshot
	Calls       func() []proxy.CallRecord
	Ladder      func(id string) (proxy.CallRecord, bool)
	Token       string
	EditorToken string
	Path        string
	Reload      func() error
}

// HistoryEntry is one attempted Apply, kept in memory for this process only.
type HistoryEntry struct {
	At          string        `json:"at"`
	Result      string        `json:"result"` // applied | refused | rolled back
	Diagnostics []config.Diag `json:"diagnostics,omitempty"`
	Detail      string        `json:"detail,omitempty"`
}

type validation struct {
	OK          bool          `json:"ok"`
	Diagnostics []config.Diag `json:"diagnostics"`
}

type editor struct {
	path    string
	reload  func() error
	mu      sync.Mutex
	history []HistoryEntry
}

// New builds the web UI handler. A viewer token is required: the UI shows
// config details and must never be exposed without authentication. An editor
// token, when set, must be different from the viewer token.
func New(opts Options) (http.Handler, error) {
	if opts.Snapshot == nil {
		return nil, errors.New("webui: no snapshot function")
	}
	if opts.Token == "" {
		return nil, errors.New("webui: empty token")
	}
	if opts.Path == "" {
		return nil, errors.New("webui: no config path")
	}
	if opts.EditorToken != "" {
		if subtle.ConstantTimeCompare([]byte(opts.EditorToken), []byte(opts.Token)) == 1 {
			return nil, errors.New("webui: editor token must differ from viewer token")
		}
		if opts.Reload == nil {
			return nil, errors.New("webui: editor token without a reload function")
		}
	}
	// Replace the real file, not a symlink pointing at it.
	path, err := filepath.EvalSymlinks(opts.Path)
	if err != nil {
		return nil, fmt.Errorf("webui: config path: %w", err)
	}
	e := &editor{path: path, reload: opts.Reload}
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		snapshot := opts.Snapshot()
		if role(r) != "editor" {
			snapshot = maskSnapshot(snapshot)
		}
		writeJSON(w, http.StatusOK, snapshot)
	})
	api.HandleFunc("GET /api/v1/config/source", func(w http.ResponseWriter, r *http.Request) {
		data, err := os.ReadFile(path)
		if err != nil {
			http.Error(w, "read config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if role(r) != "editor" {
			data = []byte(maskDigits(string(data)))
		}
		writeJSON(w, http.StatusOK, struct {
			Path string `json:"path"`
			YAML string `json:"yaml"`
		}{Path: path, YAML: string(data)})
	})
	api.HandleFunc("POST /api/v1/config/validate", func(w http.ResponseWriter, r *http.Request) {
		data, ok := readBody(w, r)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, validateYAML(data))
	})
	api.HandleFunc("GET /api/v1/config/history", func(w http.ResponseWriter, r *http.Request) {
		entries := e.historySnapshot()
		if role(r) != "editor" {
			entries = maskHistory(entries)
		}
		writeJSON(w, http.StatusOK, entries)
	})
	api.HandleFunc("GET /api/v1/calls", func(w http.ResponseWriter, r *http.Request) {
		calls := []proxy.CallRecord{}
		if opts.Calls != nil {
			calls = opts.Calls()
		}
		if role(r) != "editor" {
			masked := make([]proxy.CallRecord, len(calls))
			for i, c := range calls {
				masked[i] = maskCall(c)
			}
			calls = masked
		}
		writeJSON(w, http.StatusOK, struct {
			Calls []proxy.CallRecord `json:"calls"`
		}{Calls: calls})
	})
	api.HandleFunc("GET /api/v1/calls/{id}/ladder", func(w http.ResponseWriter, r *http.Request) {
		if opts.Ladder == nil {
			http.NotFound(w, r)
			return
		}
		rec, ok := opts.Ladder(r.PathValue("id"))
		if !ok {
			http.Error(w, "call not found", http.StatusNotFound)
			return
		}
		if role(r) != "editor" {
			rec = maskCall(rec)
		}
		writeJSON(w, http.StatusOK, rec)
	})
	api.HandleFunc("POST /api/v1/test/number", func(w http.ResponseWriter, r *http.Request) {
		// A packet-free dry run of one number against the saved config file. Viewers see the
		// digits masked; editors see them in full.
		var in previewRequest
		body := http.MaxBytesReader(w, r.Body, maxPreviewBytes)
		if err := json.NewDecoder(body).Decode(&in); err != nil {
			http.Error(w, "send JSON with peer and number", http.StatusBadRequest)
			return
		}
		if in.Peer == "" || in.Number == "" {
			http.Error(w, "peer and number are required", http.StatusBadRequest)
			return
		}
		shown := func(err error) string {
			if role(r) != "editor" {
				return maskDigits(err.Error())
			}
			return err.Error()
		}
		rt, err := testcmd.CompileForTest(e.path)
		if err != nil {
			http.Error(w, "config could not be loaded for the dry run: "+shown(err), http.StatusUnprocessableEntity)
			return
		}
		d, err := testcmd.Decide(rt, testcmd.Options{Number: in.Number, Peer: in.Peer})
		if err != nil {
			http.Error(w, shown(err), http.StatusUnprocessableEntity)
			return
		}
		writeJSON(w, http.StatusOK, previewOf(d, role(r) != "editor"))
	})
	api.HandleFunc("PUT /api/v1/config", func(w http.ResponseWriter, r *http.Request) {
		if !requireEditor(w, r) {
			return
		}
		data, ok := readBody(w, r)
		if !ok {
			return
		}
		// A draft copied from a masked view must not replace the real numbers.
		if current, err := os.ReadFile(e.path); err == nil && maskedRun.Match(data) && !maskedRun.Match(current) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok": false, "error": "the draft has masked numbers: select Load with the editor token entered, then edit that text",
			})
			return
		}
		v := validateYAML(data)
		if !v.OK {
			writeJSON(w, http.StatusBadRequest, v)
			return
		}
		status, result := e.apply(data, v, "")
		writeJSON(w, status, result)
	})
	e.routes(api)
	mux := http.NewServeMux()
	// Only the JSON API needs a token. The page is static and holds no
	// secrets; it asks the user for the tokens and sends them to the API.
	mux.Handle("/api/v1/", &auth{next: api, viewer: opts.Token, editor: opts.EditorToken})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(page))
	})
	return securityHeaders(mux), nil
}

func requireEditor(w http.ResponseWriter, r *http.Request) bool {
	if role(r) == "editor" {
		return true
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "editor token required", http.StatusForbidden)
	return false
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(value)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	defer r.Body.Close()
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfigBytes))
	if err != nil {
		http.Error(w, "config body too large or unreadable (max 1 MiB)", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return data, true
}

// validateYAML runs the same parser and checks as `callstork check`. Warnings
// are returned with a successful result so the editor can see them.
func validateYAML(data []byte) validation {
	cfg, diags := config.Parse(data)
	if cfg != nil {
		diags = append(diags, config.Check(cfg)...)
	}
	v := validation{OK: cfg != nil, Diagnostics: make([]config.Diag, 0, len(diags))}
	for _, d := range diags {
		v.Diagnostics = append(v.Diagnostics, d)
		if d.Severity == config.Error {
			v.OK = false
		}
	}
	return v
}

// apply writes data to the config file and reloads. note is empty for a normal
// Apply and says which version was restored for a roll back.
func (e *editor) apply(data []byte, v validation, note string) (int, any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	old, err := os.ReadFile(e.path)
	if err != nil {
		return http.StatusInternalServerError, map[string]any{
			"ok": false, "error": "read current config: " + err.Error(),
		}
	}
	if err := writeAtomic(e.path, data); err != nil {
		return http.StatusInternalServerError, map[string]any{
			"ok": false, "error": "write config: " + err.Error(),
		}
	}
	if err := e.reload(); err != nil {
		detail := "reload refused: " + err.Error()
		if restoreErr := writeAtomic(e.path, old); restoreErr != nil {
			detail += "; restoring the file failed: " + restoreErr.Error()
		} else {
			_ = e.reload() // the running leaf kept the old config already
			detail += "; previous config restored"
		}
		e.add(HistoryEntry{Result: "rolled back", Detail: detail, Diagnostics: v.Diagnostics})
		return http.StatusInternalServerError, map[string]any{
			"ok": false, "error": detail, "diagnostics": v.Diagnostics,
		}
	}
	e.add(HistoryEntry{Result: "applied", Detail: note, Diagnostics: v.Diagnostics})
	result := map[string]any{"ok": true, "reloaded": true, "diagnostics": v.Diagnostics}
	// The config is live now, so failing to save a copy is only a warning.
	if note == "" {
		note = "applied"
	}
	err = e.record(old, "found on disk")
	if err == nil {
		err = e.record(data, note)
	}
	if err != nil {
		result["warning"] = "applied, but the version was not saved: " + err.Error()
	}
	return http.StatusOK, result
}

// writeAtomic replaces path with data using a temp file in the same directory.
// The mode of the existing file is preserved; a new file gets 0600.
func writeAtomic(path string, data []byte) error {
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".callstork-*.yaml")
	if err != nil {
		return err
	}
	name := tmp.Name()
	done := false
	defer func() {
		_ = tmp.Close()
		if !done {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	done = true
	return nil
}

// add records an entry; the caller must hold e.mu.
func (e *editor) add(entry HistoryEntry) {
	entry.At = time.Now().UTC().Format(time.RFC3339)
	e.history = append(e.history, entry)
	if len(e.history) > historyLimit {
		e.history = e.history[len(e.history)-historyLimit:]
	}
}

func (e *editor) historySnapshot() []HistoryEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]HistoryEntry, len(e.history))
	copy(out, e.history)
	return out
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

type roleKey struct{}

type auth struct {
	next   http.Handler
	viewer string
	editor string
}

func role(r *http.Request) string {
	value, _ := r.Context().Value(roleKey{}).(string)
	return value
}

func (a *auth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(got) <= len(prefix) || got[:len(prefix)] != prefix {
		unauthorized(w)
		return
	}
	supplied := []byte(got[len(prefix):])
	isViewer := subtle.ConstantTimeCompare(supplied, []byte(a.viewer)) == 1
	isEditor := a.editor != "" && subtle.ConstantTimeCompare(supplied, []byte(a.editor)) == 1
	if !isViewer && !isEditor {
		unauthorized(w)
		return
	}
	who := "viewer"
	if isEditor {
		who = "editor"
	}
	a.next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), roleKey{}, who)))
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CallStork — config</title>
<style>
body{font:15px/1.45 system-ui,sans-serif;margin:0;padding:16px;background:#f6f4ef;color:#1f2228}
main{max-width:1100px;margin:auto;box-sizing:border-box;width:100%}h1{font-size:24px}h2{font-size:18px;margin-top:28px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #d6d0c4}
.scroll{overflow-x:auto;max-width:100%}.scroll table{min-width:520px}#versions .scroll table{min-width:0}
code{font-family:ui-monospace,monospace}.up{color:#256b46}.down{color:#9d2f2f}.muted{color:#646a75}
input,textarea,select,button{font:inherit;box-sizing:border-box;max-width:100%;border:1px solid #8a8f99;border-radius:6px;background:#fff;color:#1f2228}
input,select{padding:8px;width:280px}textarea{width:100%;min-height:260px;font:12px/1.4 ui-monospace,monospace;padding:8px}
button{min-height:40px;padding:8px 14px;cursor:pointer}button:disabled{opacity:.6;cursor:not-allowed}
.field{display:flex;flex-direction:column;gap:4px;margin:0 0 10px}.field label{font-size:14px;color:#646a75}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.diff{background:#fff;border:1px solid #d6d0c4;border-radius:6px;padding:8px;font:12px/1.5 ui-monospace,monospace;overflow-wrap:anywhere}.hint{font-size:14px;color:#646a75;margin:0}
pre{overflow:auto;white-space:pre-wrap}
@media (max-width:560px){body{padding:12px}input,select{width:100%}.row button{flex:1 1 auto}}
</style></head><body><main>
<h1>CallStork — config</h1>
<p class="muted">Read-only with the viewer token, with long numbers partly hidden. Editing and full numbers need a separate editor token from the server.</p>
<div class="field"><label for="token">Viewer token</label><input id="token" type="password" autocomplete="off"></div>
<div class="field"><label for="editor-token">Editor token</label><input id="editor-token" type="password" autocomplete="off"></div>
<p><button id="load">Load</button></p>
<p id="error" class="down"></p>
<div id="view"></div>
<h2>Recent calls</h2>
<p class="muted">The last 50 calls that matched a rule, newest first. Select a Call-ID for its ladder. The store is in memory only.</p>
<div id="calls"></div>
<div id="ladder"></div>
<h2>Apply config</h2>
<p class="muted">Check shows the same diagnostics as <code>callstork check</code>. Apply writes the file, reloads the leaf and records the result. Listen-address changes need a restart.</p>
<textarea id="yaml" spellcheck="false"></textarea>
<div class="row"><button id="check" disabled aria-describedby="why">Check draft</button> <button id="apply" disabled aria-describedby="why">Apply and reload</button> <span id="why" class="hint">Enter the editor token to check or apply a draft.</span></div>
<pre id="diags"></pre>
<h2>Recent applies</h2><div id="history"></div>
<h2>Saved versions</h2>
<p class="muted">Each accepted Apply is kept beside the config file, newest 200. Diff compares a version with the one before it.</p>
<div id="versions"></div>
<div id="diff"></div>
</main><script>
const el = (tag, text) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; return n; };
const $ = (id) => document.getElementById(id);
function table(headers, rows) {
  const t = el('table'), head = el('thead'), hr = el('tr');
  headers.forEach(h => hr.appendChild(el('th', h))); head.appendChild(hr); t.appendChild(head);
  const body = el('tbody');
  rows.forEach(cells => {
    const tr = el('tr');
    cells.forEach(c => {
      const td = el('td');
      if (c instanceof Node) td.appendChild(c); else td.textContent = c;
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
  t.appendChild(body);
  const box = el('div'); box.className = 'scroll'; box.appendChild(t); return box;
}
function show(s) {
  const v = $('view'); v.replaceChildren();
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
  if (!s.registrations || !s.registrations.length) v.appendChild(el('p', 'No registrations yet. They appear here once a device signs in.'));
  else v.appendChild(table(['peer','registrar','state','expires','last error'], s.registrations.map(r =>
    [r.peer, r.registrar, r.state, r.expires || '—', r.last_error || '—'])));
}
function showCalls(calls) {
  const out = $('calls'); out.replaceChildren();
  if (!calls || !calls.length) { out.appendChild(el('p', 'No calls yet.')); return; }
  out.appendChild(table(['call','started','caller','number','rule','members tried','result','ms'],
    calls.map(c => {
      const id = el('button', c.id);
      id.title = 'Show ladder';
      id.addEventListener('click', () => showLadder(c.id));
      return [id, c.started, c.caller || '—', c.number, c.rule,
              (c.legs || []).map(l => l.member + ' ' + l.outcome).join(', ') || '—',
              c.result, c.ms];
    })));
}
// read uses the editor token when there is a working one, so editors see numbers in full.
async function read(url) {
  const editor = $('editor-token').value;
  if (editor) {
    const data = await request(url, editor);
    if (data.error !== 'HTTP 401') return data;
  }
  return request(url, $('token').value);
}
let loaded = '';
async function showSource() {
  const source = await read('/api/v1/config/source');
  loaded = source.yaml || '';
  $('yaml').value = loaded;
}
async function showLadder(id) {
  const out = $('ladder'); out.replaceChildren();
  const rec = await read('/api/v1/calls/' + encodeURIComponent(id) + '/ladder');
  if (rec.error) { out.appendChild(el('p', rec.error)); return; }
  out.appendChild(el('h3', (rec.number || 'call') + ' — ' + rec.rule + ' — ' + rec.result));
  out.appendChild(table(['at ms','from','to','message'], (rec.ladder || []).map(e =>
    [e.at_ms, e.from, e.to, e.method || (e.status ? 'SIP ' + e.status : e.detail || '—')])));
}
function showDiags(result) {
  const out = $('diags'); out.replaceChildren();
  (result.diagnostics || []).forEach(d => {
    out.appendChild(el('div', d.severity + ' ' + d.line + ':' + d.column + ' ' + d.path + ': ' + d.message));
  });
  if (result.error) out.appendChild(el('div', result.error));
  if (result.warning) out.appendChild(el('div', result.warning));
  if (!out.childNodes.length && result.ok) out.appendChild(el('div', 'No problems found.'));
}
async function request(url, token, method, body) {
  const opts = {method: method || 'GET', headers: {Authorization: 'Bearer ' + token}};
  if (body !== undefined) { opts.headers['Content-Type'] = 'text/plain'; opts.body = body; }
  const res = await fetch(url, opts);
  let data; try { data = await res.json(); } catch (e) { data = {error: 'HTTP ' + res.status}; }
  if (!res.ok && !data.error) data.error = 'HTTP ' + res.status;
  return data;
}
function twoLines(main, detail) {
  const box = el('div'); box.appendChild(el('div', main));
  box.appendChild(el('div', detail)).className = 'muted'; return box;
}
async function showVersions() {
  const out = $('versions'); out.replaceChildren(); $('diff').replaceChildren();
  const data = await read('/api/v1/config/versions');
  if (data.error) { out.appendChild(el('p', data.error)); return; }
  if (!data.versions.length) { out.appendChild(el('p', 'No saved versions yet. The first Apply saves the config before and after.')); return; }
  out.appendChild(table(['version','change',''], data.versions.map(v => {
    const open = el('button', 'Diff');
    open.setAttribute('aria-label', 'Diff version ' + v.version);
    open.addEventListener('click', () => showVersionDiff(v.version));
    return [twoLines('v' + v.version + (v.live ? ' (live)' : ''), v.at), twoLines(v.note, '+' + v.added + ' −' + v.removed + ' lines'), open];
  })));
}
async function showVersionDiff(n) {
  const out = $('diff'); out.replaceChildren();
  const data = await read('/api/v1/config/versions/' + n + '/diff');
  if (data.error) { out.appendChild(el('p', data.error)); return; }
  const head = el('div'); head.className = 'row';
  head.appendChild(el('h3', data.from ? 'Version ' + n + ' vs ' + data.from : 'Version ' + n + ' (first saved)'));
  if (data.from) {
    const back = el('button', 'Roll back to ' + data.from);
    back.id = 'rollback'; back.disabled = !$('editor-token').value;
    back.addEventListener('click', () => rollBack(data.from, back));
    head.appendChild(back);
  }
  out.appendChild(head);
  const pre = el('pre'); pre.className = 'diff';
  data.lines.forEach(l => {
    const line = el('div', l.op === '@' ? l.text : l.op + ' ' + l.text);
    line.className = l.op === '+' ? 'up' : l.op === '-' ? 'down' : '';
    pre.appendChild(line);
  });
  if (!data.lines.length) pre.textContent = 'No line changes.';
  out.appendChild(pre);
  out.appendChild(el('p', 'Rolling back reloads the leaf without dropping calls and saves the old content as a new version.')).className = 'hint';
}
async function rollBack(n, button) {
  button.disabled = true;
  const result = await request('/api/v1/config/rollback/' + n, $('editor-token').value, 'POST');
  showDiags(result);
  await refresh();
  const note = result.error || result.warning || 'Rolled back to version ' + n + '.';
  $('diff').replaceChildren(el('p', note));
}
async function refresh() {
  $('error').textContent = '';
  const token = $('token').value;
  $('ladder').replaceChildren();
  sessionStorage.setItem('callstork-token', token);
  sessionStorage.setItem('callstork-editor-token', $('editor-token').value);
  try {
    show(await read('/api/v1/config'));
    await showSource();
    const history = await read('/api/v1/config/history');
    $('history').replaceChildren(table(['at','result','detail'], (history || []).map(h =>
      [h.at, h.result, h.detail || (h.diagnostics || []).map(d => d.message).join('; ')])));
    await showVersions();
    const calls = await read('/api/v1/calls');
    showCalls(calls.calls || []);
  } catch (e) { $('error').textContent = String(e); }
}
$('load').addEventListener('click', refresh);
// An untouched draft is fetched again when the editor token changes.
$('editor-token').addEventListener('change', () => { if (loaded && $('yaml').value === loaded) showSource(); });
$('check').addEventListener('click', async () => {
  const token = $('editor-token').value || $('token').value;
  showDiags(await request('/api/v1/config/validate', token, 'POST', $('yaml').value));
});
$('apply').addEventListener('click', async () => {
  const result = await request('/api/v1/config', $('editor-token').value, 'PUT', $('yaml').value);
  showDiags(result);
  if (result.ok) await refresh();
});
$('editor-token').addEventListener('input', () => {
  const on = $('editor-token').value.length > 0;
  $('check').disabled = !on; $('apply').disabled = !on; $('why').hidden = on;
  if ($('rollback')) $('rollback').disabled = !on;
});
const saved = sessionStorage.getItem('callstork-token');
if (saved) { $('token').value = saved; $('editor-token').value = sessionStorage.getItem('callstork-editor-token') || ''; refresh(); }
</script></body></html>
`
