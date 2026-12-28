package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/chrisnock-personal/callstork/internal/proxy"
)

func versionHandler(t *testing.T, path string, reload func() error) http.Handler {
	t.Helper()
	return testHandler(t, func() proxy.Snapshot { return proxy.Snapshot{} }, "view", "edit", path, reload)
}

func renamed(name string) string {
	return strings.Replace(validYAML, "name: local\n", "name: "+name+"\n", 1)
}

func listVersions(t *testing.T, h http.Handler) []versionSummary {
	t.Helper()
	rec := call(h, http.MethodGet, "/api/v1/config/versions", "view", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("versions: %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Versions []versionSummary `json:"versions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got.Versions
}

func mustApply(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := call(h, http.MethodPut, "/api/v1/config", "edit", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	return rec
}

func fileIs(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("config file = %q, want %q", got, want)
	}
}

func TestVersionsAreSavedDiffedAndRolledBack(t *testing.T) {
	path := testFile(t, validYAML)
	reloads := 0
	h := versionHandler(t, path, func() error { reloads++; return nil })
	if got := listVersions(t, h); len(got) != 0 {
		t.Fatalf("versions before any apply: %+v", got)
	}
	mustApply(t, h, renamed("second"))
	got := listVersions(t, h)
	if len(got) != 2 || got[0].Version != 2 || !got[0].Live || got[0].Note != "applied" ||
		got[0].Added != 1 || got[0].Removed != 1 || got[1].Note != "found on disk" || got[1].Live {
		t.Fatalf("after first apply: %+v", got)
	}
	// Applying the same text again saves nothing new.
	mustApply(t, h, renamed("second"))
	if got := listVersions(t, h); len(got) != 2 {
		t.Fatalf("same text saved twice: %+v", got)
	}

	// Saved versions outlive the process.
	h = versionHandler(t, path, func() error { reloads++; return nil })
	rec := call(h, http.MethodGet, "/api/v1/config/versions/2/diff", "edit", "")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `"from": 1`) ||
		!strings.Contains(body, "- name: local") || !strings.Contains(body, "- name: second") {
		t.Fatalf("diff: %d %s", rec.Code, body)
	}

	before := reloads
	rec = call(h, http.MethodPost, "/api/v1/config/rollback/1", "edit", "")
	if rec.Code != http.StatusOK || reloads != before+1 {
		t.Fatalf("roll back: %d reloads=%d %s", rec.Code, reloads-before, rec.Body.String())
	}
	fileIs(t, path, validYAML)
	got = listVersions(t, h)
	if len(got) != 3 || got[0].Version != 3 || got[0].Note != "restored v1" || !got[0].Live {
		t.Fatalf("after roll back: %+v", got)
	}
}

func TestVersionsMaskDigitsForViewers(t *testing.T) {
	path := testFile(t, validYAML)
	h := versionHandler(t, path, func() error { return nil })
	mustApply(t, h, validYAML+"# line 447700900123\n")
	view := call(h, http.MethodGet, "/api/v1/config/versions/2/diff", "view", "").Body.String()
	edit := call(h, http.MethodGet, "/api/v1/config/versions/2/diff", "edit", "").Body.String()
	if strings.Contains(view, "447700900123") || !strings.Contains(view, "123") {
		t.Errorf("viewer diff not masked: %s", view)
	}
	if !strings.Contains(edit, "447700900123") {
		t.Errorf("editor diff masked: %s", edit)
	}
}

func TestRollBackNeedsEditorAndAValidVersion(t *testing.T) {
	path := testFile(t, validYAML)
	h := versionHandler(t, path, func() error { return nil })
	mustApply(t, h, renamed("second"))
	for _, tc := range []struct {
		method, path, token string
		want                int
	}{
		{http.MethodPost, "/api/v1/config/rollback/1", "view", http.StatusForbidden},
		{http.MethodPost, "/api/v1/config/rollback/1", "", http.StatusUnauthorized},
		{http.MethodPost, "/api/v1/config/rollback/9", "edit", http.StatusNotFound},
		{http.MethodPost, "/api/v1/config/rollback/x", "edit", http.StatusBadRequest},
		{http.MethodGet, "/api/v1/config/versions/9/diff", "view", http.StatusNotFound},
		{http.MethodGet, "/api/v1/config/versions/0/diff", "view", http.StatusBadRequest},
	} {
		if rec := call(h, tc.method, tc.path, tc.token, ""); rec.Code != tc.want {
			t.Errorf("%s %s as %q: %d, want %d", tc.method, tc.path, tc.token, rec.Code, tc.want)
		}
	}
	fileIs(t, path, renamed("second"))
}

func TestRefusedReloadSavesNoVersion(t *testing.T) {
	path := testFile(t, validYAML)
	refuse := false
	h := versionHandler(t, path, func() error {
		if refuse {
			refuse = false
			return &refusedError{}
		}
		return nil
	})
	refuse = true
	if rec := call(h, http.MethodPut, "/api/v1/config", "edit", renamed("refused")); rec.Code != http.StatusInternalServerError {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	if got := listVersions(t, h); len(got) != 0 {
		t.Fatalf("a refused apply was saved: %+v", got)
	}
	mustApply(t, h, renamed("second"))
	refuse = true
	if rec := call(h, http.MethodPost, "/api/v1/config/rollback/1", "edit", ""); rec.Code != http.StatusInternalServerError {
		t.Fatalf("refused roll back: %d %s", rec.Code, rec.Body.String())
	}
	fileIs(t, path, renamed("second"))
	if got := listVersions(t, h); len(got) != 2 {
		t.Fatalf("a refused roll back was saved: %+v", got)
	}
}

func TestApplyStillWorksWhenVersionsCannotBeSaved(t *testing.T) {
	path := testFile(t, validYAML)
	// A symlink where the directory belongs must not be followed.
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, path+versionsSuffix); err != nil {
		t.Fatal(err)
	}
	h := versionHandler(t, path, func() error { return nil })
	rec := mustApply(t, h, renamed("second"))
	if !strings.Contains(rec.Body.String(), "version was not saved") {
		t.Errorf("no warning: %s", rec.Body.String())
	}
	fileIs(t, path, renamed("second"))
	if entries, err := os.ReadDir(elsewhere); err != nil || len(entries) != 0 {
		t.Errorf("wrote through the symlink: %v %v", entries, err)
	}
}

func TestOnlyTheNewestVersionsAreKept(t *testing.T) {
	path := testFile(t, validYAML)
	e := &editor{path: path}
	for i := range versionsKept + 3 {
		if err := e.record([]byte("n: "+strconv.Itoa(i)+"\n"), "applied"); err != nil {
			t.Fatal(err)
		}
	}
	numbers, err := e.versionNumbers()
	if err != nil {
		t.Fatal(err)
	}
	if len(numbers) != versionsKept || numbers[0] != 4 || numbers[len(numbers)-1] != versionsKept+3 {
		t.Fatalf("kept %d: %d..%d", len(numbers), numbers[0], numbers[len(numbers)-1])
	}
	info, err := os.Stat(e.versionFile(4))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("version file mode: %v %v", info, err)
	}
}

func TestDiffLines(t *testing.T) {
	show := func(lines []diffLine) []string {
		var out []string
		for _, l := range lines {
			out = append(out, l.Op+l.Text)
		}
		return out
	}
	got := show(diffLines("a\nb\nc\nd\n", "a\nc\nx\nd\n"))
	if want := []string{" a", "-b", " c", "+x", " d"}; !slices.Equal(got, want) {
		t.Errorf("diff = %q, want %q", got, want)
	}
	got = show(withContext(diffLines("1\n2\n3\n4\n5\n6\n", "1\n2\n3\n4\n5\nsix\n")))
	if want := []string{"@…", " 3", " 4", " 5", "-6", "+six"}; !slices.Equal(got, want) {
		t.Errorf("context = %q, want %q", got, want)
	}
	if got := diffLines("", ""); len(got) != 0 {
		t.Errorf("empty diff = %v", got)
	}
}
