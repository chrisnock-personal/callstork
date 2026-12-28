package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrisnock-personal/callstork/internal/proxy"
)

const validYAML = `version: 1
listen:
  peer: { address: 127.0.0.1, port: 5060 }
  lan:  { address: 127.0.0.1, port: 5060 }
peers:
  - name: lab
    allow: [127.0.0.0/8]
    match_field: request_uri_user
rules:
  - name: local
    match: { methods: [INVITE], number: '^4(\d{3})$' }
    action: { pool: local }
pools:
  local:
    strategy: first-available
    members:
      - uri: 'sip:127.0.0.1:5070'
`

func testFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testHandler(t *testing.T, snapshot func() proxy.Snapshot, token, editor, path string, reload func() error) http.Handler {
	t.Helper()
	h, err := New(Options{Snapshot: snapshot, Token: token, EditorToken: editor, Path: path, Reload: reload})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func call(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRequiresToken(t *testing.T) {
	snapshot := func() proxy.Snapshot { return proxy.Snapshot{} }
	path := testFile(t, validYAML)
	if _, err := New(Options{Snapshot: snapshot, Path: path}); err == nil {
		t.Fatal("empty viewer token was accepted")
	}
	if _, err := New(Options{Token: "secret", Path: path}); err == nil {
		t.Fatal("nil snapshot was accepted")
	}
	if _, err := New(Options{Snapshot: snapshot, Token: "secret"}); err == nil {
		t.Fatal("empty config path was accepted")
	}
	if _, err := New(Options{Snapshot: snapshot, Token: "secret", Path: path, EditorToken: "secret", Reload: func() error { return nil }}); err == nil {
		t.Fatal("the same token was accepted for viewer and editor")
	}
	if _, err := New(Options{Snapshot: snapshot, Token: "secret", Path: path, EditorToken: "editor"}); err == nil {
		t.Fatal("editor token without a reload function was accepted")
	}
	h := testHandler(t, snapshot, "secret", "", path, nil)
	if rec := call(h, http.MethodGet, "/api/v1/config", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("/api/v1/config without token: %d, want 401", rec.Code)
	}
	if rec := call(h, http.MethodGet, "/api/v1/config", "wrong", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d, want 401", rec.Code)
	}
}

func TestConfigEndpoint(t *testing.T) {
	snapshot := func() proxy.Snapshot {
		return proxy.Snapshot{
			PeerSocket: proxy.SocketView{Listen: "0.0.0.0:5060", Advertise: "192.0.2.10", Port: 5060, Transport: "udp"},
			Peers: []proxy.PeerView{{
				Name: "itsp", Allow: []string{"198.51.100.0/24"},
				Registration: &proxy.RegistrationView{Registrar: "sip:198.51.100.9", PasswordEnv: "ITSP_PASSWORD", State: "registered"},
			}},
			Pools: []proxy.PoolView{{Name: "pbx", Strategy: "least-calls",
				Members: []proxy.MemberView{{URI: "sip:192.0.2.30", Up: true, Calls: 2}}}},
		}
	}
	h := testHandler(t, snapshot, "secret", "", testFile(t, validYAML), nil)
	rec := call(h, http.MethodGet, "/api/v1/config", "secret", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var got proxy.Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, rec.Body.String())
	}
	if len(got.Peers) != 1 || got.Peers[0].Registration.PasswordEnv != "ITSP_PASSWORD" ||
		len(got.Pools) != 1 || got.Pools[0].Members[0].Calls != 2 {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
	if strings.Contains(rec.Body.String(), "password\"") {
		t.Fatalf("a password field leaked: %s", rec.Body.String())
	}
}

func TestPageNeedsNoToken(t *testing.T) {
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "", testFile(t, validYAML), nil)
	rec := call(h, http.MethodGet, "/", "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>CallStork") {
		t.Fatalf("page without token: status %d, body %q", rec.Code, rec.Body.String())
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP missing or weak: %q", csp)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	if rec := call(h, http.MethodGet, "/nope", "", ""); rec.Code != http.StatusNotFound {
		t.Errorf("/nope: %d, want 404", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatal("the token appears in the page")
	}
}

// The page is checked for the phone fixes here and in a browser by
// tests/webui_phone.py, which reads the page this test writes when
// CALLSTORK_DUMP_PAGE names a directory.
func TestPagePhoneFixes(t *testing.T) {
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "", testFile(t, validYAML), nil)
	rec := call(h, http.MethodGet, "/", "", "")
	body := rec.Body.String()
	for _, want := range []string{
		"box.className = 'scroll'",
		"Enter the editor token to check or apply a draft.",
		`<label for="editor-token">Editor token</label>`,
		"No registrations yet.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(body, "Intended YAML") {
		t.Error("the prefilled example text is still in the page")
	}
	if dir := os.Getenv("CALLSTORK_DUMP_PAGE"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "page.html"), rec.Body.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestValidateUsesCheckRules(t *testing.T) {
	path := testFile(t, validYAML)
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "editor", path, func() error { return nil })
	rec := call(h, http.MethodPost, "/api/v1/config/validate", "secret", validYAML)
	var ok validation
	if err := json.Unmarshal(rec.Body.Bytes(), &ok); err != nil || !ok.OK {
		t.Fatalf("valid config refused: %d %s", rec.Code, rec.Body.String())
	}
	bad := strings.Replace(validYAML, "version: 1", "version: 2", 1)
	rec = call(h, http.MethodPost, "/api/v1/config/validate", "secret", bad)
	var got validation
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.OK || len(got.Diagnostics) == 0 || got.Diagnostics[0].Path != "version" {
		t.Fatalf("version 2 should be an error on version: %+v", got)
	}
	rec = call(h, http.MethodPost, "/api/v1/config/validate", "secret", "listen: [")
	got = validation{}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.OK || len(got.Diagnostics) == 0 || !strings.Contains(got.Diagnostics[0].Msg, "valid YAML") {
		t.Fatalf("broken YAML should be refused: %+v", got)
	}
}

func TestSourceAndHistoryAreReadOnly(t *testing.T) {
	path := testFile(t, validYAML)
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "", path, nil)
	rec := call(h, http.MethodGet, "/api/v1/config/source", "secret", "")
	var source struct {
		Path string `json:"path"`
		YAML string `json:"yaml"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &source); err != nil || source.YAML != maskDigits(validYAML) || source.Path != path {
		t.Fatalf("source: %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
	rec = call(h, http.MethodGet, "/api/v1/config/history", "secret", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "[]") {
		t.Fatalf("history: %d %s", rec.Code, rec.Body.String())
	}
}

func TestApplyNeedsEditorToken(t *testing.T) {
	path := testFile(t, validYAML)
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "editor", path, func() error { return nil })
	rec := call(h, http.MethodPut, "/api/v1/config", "secret", validYAML)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer token applied config: %d %s", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(path)
	if string(data) != validYAML {
		t.Fatal("config changed without the editor token")
	}
	if rec := call(h, http.MethodPut, "/api/v1/config", "", validYAML); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d, want 401", rec.Code)
	}
}

func TestApplyRejectsInvalidConfig(t *testing.T) {
	path := testFile(t, validYAML)
	reloads := 0
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "editor", path, func() error { reloads++; return nil })
	bad := strings.Replace(validYAML, "version: 1", "version: 2", 1)
	rec := call(h, http.MethodPut, "/api/v1/config", "editor", bad)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid config: %d %s", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(path)
	if string(data) != validYAML || reloads != 0 {
		t.Fatalf("invalid config changed the file or reloaded: reloads=%d", reloads)
	}
	rec = call(h, http.MethodPut, "/api/v1/config", "editor", strings.Repeat("x", maxConfigBytes+1))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d, want 413", rec.Code)
	}
}

func TestApplyWritesReloadsAndRecords(t *testing.T) {
	path := testFile(t, validYAML)
	reloads := 0
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "editor", path, func() error { reloads++; return nil })
	want := strings.Replace(validYAML, "port: 5060", "port: 5070", 1)
	rec := call(h, http.MethodPut, "/api/v1/config", "editor", want)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reloaded": true`) {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	if reloads != 1 {
		t.Errorf("reload called %d times, want 1", reloads)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("file not replaced: %q (%v)", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v (%v), want 0600", info, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".callstork-") {
			t.Errorf("temp file left behind: %s", entry.Name())
		}
	}
	rec = call(h, http.MethodGet, "/api/v1/config/history", "secret", "")
	if !strings.Contains(rec.Body.String(), `"result": "applied"`) {
		t.Fatalf("history: %s", rec.Body.String())
	}
}

func TestApplyRollsBackWhenReloadRefuses(t *testing.T) {
	path := testFile(t, validYAML)
	reloads := 0
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "editor", path, func() error {
		reloads++
		return errRefused
	})
	want := strings.Replace(validYAML, "port: 5060", "port: 5070", 1)
	rec := call(h, http.MethodPut, "/api/v1/config", "editor", want)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("refused reload: %d %s", rec.Code, rec.Body.String())
	}
	data, _ := os.ReadFile(path)
	if string(data) != validYAML {
		t.Fatalf("old config not restored: %q", data)
	}
	if reloads != 2 {
		t.Errorf("reload called %d times, want 2 (apply then restore)", reloads)
	}
	rec = call(h, http.MethodGet, "/api/v1/config/history", "secret", "")
	if !strings.Contains(rec.Body.String(), `"result": "rolled back"`) {
		t.Fatalf("history: %s", rec.Body.String())
	}
}

func TestApplyFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.yaml")
	link := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(target, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	h := testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "secret", "editor", link, func() error { return nil })
	want := strings.Replace(validYAML, "port: 5060", "port: 5070", 1)
	if rec := call(h, http.MethodPut, "/api/v1/config", "editor", want); rec.Code != http.StatusOK {
		t.Fatalf("apply through symlink: %d %s", rec.Code, rec.Body.String())
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != want {
		t.Fatalf("target not updated: %q (%v)", data, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the symlink was replaced: %v (%v)", info, err)
	}
}

var errRefused = &refusedError{}

type refusedError struct{}

func (*refusedError) Error() string { return "listen addresses changed: restart to apply them" }

func TestCallsAndLadder(t *testing.T) {
	rec := proxy.CallRecord{
		ID: "abc@example", Number: "447700900123", Caller: "1000", Rule: "dids",
		Result: "answered", Ms: 4302,
		Legs: []proxy.CallLeg{{Member: "192.0.2.30:5060", Outcome: "answered", Status: 200}},
		Ladder: []proxy.CallEvent{
			{AtMs: 0, From: "caller", To: "leaf", Method: "INVITE"},
			{AtMs: 4302, From: "leaf", To: "caller", Status: 200},
		},
	}
	h, err := New(Options{
		Snapshot: func() proxy.Snapshot { return proxy.Snapshot{} },
		Calls:    func() []proxy.CallRecord { return []proxy.CallRecord{rec} },
		Ladder: func(id string) (proxy.CallRecord, bool) {
			if id != rec.ID {
				return proxy.CallRecord{}, false
			}
			return rec, true
		},
		Token: "secret", Path: testFile(t, validYAML),
	})
	if err != nil {
		t.Fatal(err)
	}

	res := call(h, http.MethodGet, "/api/v1/calls", "secret", "")
	if res.Code != http.StatusOK {
		t.Fatalf("/api/v1/calls: %d %s", res.Code, res.Body.String())
	}
	var list struct {
		Calls []proxy.CallRecord `json:"calls"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Calls) != 1 || list.Calls[0].ID != rec.ID {
		t.Fatalf("calls = %+v, want one record %q", list.Calls, rec.ID)
	}

	res = call(h, http.MethodGet, "/api/v1/calls/"+rec.ID+"/ladder", "secret", "")
	if res.Code != http.StatusOK {
		t.Fatalf("ladder: %d %s", res.Code, res.Body.String())
	}
	var got proxy.CallRecord
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Ladder) != 2 || got.Ladder[1].Status != 200 {
		t.Fatalf("ladder = %+v, want two rows ending in 200", got.Ladder)
	}

	if res := call(h, http.MethodGet, "/api/v1/calls/missing/ladder", "secret", ""); res.Code != http.StatusNotFound {
		t.Errorf("missing ladder: %d, want 404", res.Code)
	}
	if res := call(h, http.MethodGet, "/api/v1/calls", "", ""); res.Code != http.StatusUnauthorized {
		t.Errorf("calls without token: %d, want 401", res.Code)
	}
}

func previewCall(t *testing.T, h http.Handler, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/test/number", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNumberPreviewEditorSeesDigitsViewerSeesMasked(t *testing.T) {
	snapshot := func() proxy.Snapshot { return proxy.Snapshot{} }
	path := testFile(t, validYAML)
	h := testHandler(t, snapshot, "secret", "editor", path, func() error { return nil })

	rec := previewCall(t, h, "editor", `{"peer":"lab","number":"4123"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("editor preview: %d %s", rec.Code, rec.Body.String())
	}
	var full previewView
	if err := json.Unmarshal(rec.Body.Bytes(), &full); err != nil {
		t.Fatal(err)
	}
	if full.Masked || full.Number != "4123" || full.Rule != "local" {
		t.Errorf("editor preview = %+v, want full number and rule local", full)
	}

	rec = previewCall(t, h, "secret", `{"peer":"lab","number":"4123"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer preview: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "4123") {
		t.Errorf("viewer reply shows the full number: %s", rec.Body.String())
	}
	var masked previewView
	if err := json.Unmarshal(rec.Body.Bytes(), &masked); err != nil {
		t.Fatal(err)
	}
	if !masked.Masked || masked.Number != "•123" || masked.Rule != "local" {
		t.Errorf("viewer preview = %+v, want masked number •123 and rule local", masked)
	}
}

func TestNumberPreviewRefusesBadInput(t *testing.T) {
	snapshot := func() proxy.Snapshot { return proxy.Snapshot{} }
	path := testFile(t, validYAML)
	h := testHandler(t, snapshot, "secret", "editor", path, func() error { return nil })

	if rec := previewCall(t, h, "", `{"peer":"lab","number":"4123"}`); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d, want 401", rec.Code)
	}
	if rec := previewCall(t, h, "secret", `{"peer":"lab"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("no number: %d, want 400", rec.Code)
	}
	if rec := previewCall(t, h, "secret", `not json`); rec.Code != http.StatusBadRequest {
		t.Errorf("bad JSON: %d, want 400", rec.Code)
	}
	if rec := previewCall(t, h, "secret", `{"peer":"nope","number":"4123"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("unknown peer: %d, want 422", rec.Code)
	}
}

func TestMaskDigitsKeepsLastThree(t *testing.T) {
	if got := maskDigits("447700900456"); got != strings.Repeat("•", 9)+"456" {
		t.Errorf("maskDigits = %q", got)
	}
	if got := maskDigits("ext 12 ok"); got != "ext 12 ok" {
		t.Errorf("short digit runs changed: %q", got)
	}
}
