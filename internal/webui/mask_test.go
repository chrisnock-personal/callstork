package webui

import (
	"net/http"
	"strings"
	"testing"

	"github.com/chrisnock-personal/callstork/internal/proxy"
	"github.com/chrisnock-personal/callstork/internal/register"
)

func TestOnlyEditorsSeeFullNumbers(t *testing.T) {
	const number = "447700900123"
	const uri = "sip:" + number + "@192.0.2.30:5060"
	snapshot := proxy.Snapshot{
		Peers: []proxy.PeerView{{Name: "trunk", Registration: &proxy.RegistrationView{Registrar: uri, Username: number}}},
		Rules: []proxy.RuleView{{Name: "line", Number: "^" + number + "$", FromUser: number, Target: uri,
			RequestURI: uri, AddHeaders: [][2]string{{"X-Line", number}}}},
		Pools:         []proxy.PoolView{{Name: "pbx", Members: []proxy.MemberView{{URI: uri}}}},
		Registrations: []register.Status{{Registrar: uri, LastError: "refused " + number}},
	}
	record := proxy.CallRecord{ID: "one", Number: number, Caller: number,
		Legs:   []proxy.CallLeg{{Member: uri}},
		Ladder: []proxy.CallEvent{{From: "caller", To: uri, Detail: "to " + number}}}
	path := testFile(t, validYAML+"# line "+number+"\n")
	h, err := New(Options{
		Snapshot: func() proxy.Snapshot { return snapshot },
		Calls:    func() []proxy.CallRecord { return []proxy.CallRecord{record} },
		Ladder:   func(string) (proxy.CallRecord, bool) { return record, true },
		Token:    "view", EditorToken: "edit", Path: path, Reload: func() error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/api/v1/config", "/api/v1/config/source", "/api/v1/calls", "/api/v1/calls/one/ladder"} {
		view := call(h, http.MethodGet, route, "view", "")
		if view.Code != http.StatusOK || strings.Contains(view.Body.String(), number) {
			t.Errorf("%s as viewer: %d %s", route, view.Code, view.Body.String())
		}
		// Asked second, so it also shows that masking did not change the stored values.
		if edit := call(h, http.MethodGet, route, "edit", ""); !strings.Contains(edit.Body.String(), number) {
			t.Errorf("%s as editor lost the number: %s", route, edit.Body.String())
		}
	}
}

func TestApplyRefusesMaskedDraft(t *testing.T) {
	path := testFile(t, validYAML)
	h := versionHandler(t, path, func() error { return nil })
	rec := call(h, http.MethodPut, "/api/v1/config", "edit", validYAML+"# line •••••••••123\n")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "masked numbers") {
		t.Fatalf("masked draft: %d %s", rec.Code, rec.Body.String())
	}
	fileIs(t, path, validYAML)
}
