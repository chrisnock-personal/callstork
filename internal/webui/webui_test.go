package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrisnock-personal/callstork/internal/proxy"
)

func TestRequiresToken(t *testing.T) {
	snapshot := func() proxy.Snapshot { return proxy.Snapshot{} }
	if _, err := New(snapshot, ""); err == nil {
		t.Fatal("empty token was accepted")
	}
	if _, err := New(nil, "secret"); err == nil {
		t.Fatal("nil snapshot was accepted")
	}
	h, err := New(snapshot, "secret")
	if err != nil {
		t.Fatal(err)
	}
	rec0 := httptest.NewRecorder()
	h.ServeHTTP(rec0, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
	if rec0.Code != http.StatusUnauthorized {
		t.Errorf("/api/v1/config without token: %d, want 401", rec0.Code)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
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
	h, err := New(snapshot, "secret")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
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
	h, err := New(func() proxy.Snapshot { return proxy.Snapshot{} }, "secret")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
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
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("/nope: %d, want 404", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatal("the token appears in the page")
	}
}
