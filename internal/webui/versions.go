package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	versionsSuffix = ".versions" // directory beside the config file
	versionsKept   = 200
	diffContext    = 3
	maxDiffCells   = 4_000_000 // larger changes are shown as remove-all, add-all
)

var versionName = regexp.MustCompile(`^v([0-9]{1,9})\.json$`)

// savedVersion is one config that the running leaf accepted, as stored on disk.
type savedVersion struct {
	Version int    `json:"version"`
	At      string `json:"at"`
	Note    string `json:"note"`
	YAML    string `json:"yaml"`
}

type versionSummary struct {
	Version int    `json:"version"`
	At      string `json:"at"`
	Note    string `json:"note"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Live    bool   `json:"live"`
}

type diffLine struct {
	Op   string `json:"op"` // "+", "-", " " or "@" (unchanged lines left out)
	Text string `json:"text"`
}

func (e *editor) versionsDir() string { return e.path + versionsSuffix }

// versionNumbers lists the stored version numbers, oldest first. A missing
// directory means nothing is stored yet; a symlink in its place is refused.
func (e *editor) versionNumbers() ([]int, error) {
	info, err := os.Lstat(e.versionsDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", e.versionsDir())
	}
	entries, err := os.ReadDir(e.versionsDir())
	if err != nil {
		return nil, err
	}
	var numbers []int
	for _, entry := range entries {
		if m := versionName.FindStringSubmatch(entry.Name()); m != nil && entry.Type().IsRegular() {
			n, _ := strconv.Atoi(m[1])
			numbers = append(numbers, n)
		}
	}
	slices.Sort(numbers)
	return numbers, nil
}

func (e *editor) versionFile(n int) string {
	return filepath.Join(e.versionsDir(), fmt.Sprintf("v%06d.json", n))
}

func (e *editor) readVersion(n int) (savedVersion, error) {
	var v savedVersion
	data, err := os.ReadFile(e.versionFile(n))
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, err
	}
	v.Version = n
	return v, nil
}

// record stores yaml as the newest version unless it already is. The caller
// must hold e.mu.
func (e *editor) record(yaml []byte, note string) error {
	numbers, err := e.versionNumbers()
	if err != nil {
		return err
	}
	next := 1
	if len(numbers) > 0 {
		last := numbers[len(numbers)-1]
		if v, err := e.readVersion(last); err == nil && v.YAML == string(yaml) {
			return nil
		}
		next = last + 1
	}
	if err := os.Mkdir(e.versionsDir(), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	data, err := json.Marshal(savedVersion{
		Version: next, At: time.Now().UTC().Format(time.RFC3339), Note: note, YAML: string(yaml),
	})
	if err != nil {
		return err
	}
	if err := writeAtomic(e.versionFile(next), data); err != nil {
		return err
	}
	numbers = append(numbers, next)
	for len(numbers) > versionsKept {
		if err := os.Remove(e.versionFile(numbers[0])); err != nil {
			return err
		}
		numbers = numbers[1:]
	}
	return nil
}

// versions returns every readable stored version, newest first. The newest one
// is marked live when it matches the config file.
func (e *editor) versions() ([]versionSummary, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	numbers, err := e.versionNumbers()
	if err != nil {
		return nil, err
	}
	current, err := os.ReadFile(e.path)
	if err != nil {
		return nil, err
	}
	out := []versionSummary{}
	before := ""
	for i, n := range numbers {
		v, err := e.readVersion(n)
		if err != nil {
			continue
		}
		s := versionSummary{Version: n, At: v.At, Note: v.Note,
			Live: i == len(numbers)-1 && v.YAML == string(current)}
		for _, l := range diffLines(before, v.YAML) {
			switch l.Op {
			case "+":
				s.Added++
			case "-":
				s.Removed++
			}
		}
		before = v.YAML
		out = append(out, s)
	}
	slices.Reverse(out)
	return out, nil
}

// diff compares version n with the stored version before it. from is 0 when
// there is none.
func (e *editor) diff(n int) (from int, lines []diffLine, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	numbers, err := e.versionNumbers()
	if err != nil {
		return 0, nil, err
	}
	i, found := slices.BinarySearch(numbers, n)
	if !found {
		return 0, nil, os.ErrNotExist
	}
	to, err := e.readVersion(n)
	if err != nil {
		return 0, nil, err
	}
	before := ""
	if i > 0 {
		prev, err := e.readVersion(numbers[i-1])
		if err != nil {
			return 0, nil, err
		}
		from, before = prev.Version, prev.YAML
	}
	return from, withContext(diffLines(before, to.YAML)), nil
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// diffLines is a line diff: common lines at both ends are matched first, then
// the longest common subsequence of what is left.
func diffLines(before, after string) []diffLine {
	a, b := splitLines(before), splitLines(after)
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	end := 0
	for end < len(a)-start && end < len(b)-start && a[len(a)-1-end] == b[len(b)-1-end] {
		end++
	}
	out := []diffLine{}
	add := func(op string, lines ...string) {
		for _, l := range lines {
			out = append(out, diffLine{Op: op, Text: l})
		}
	}
	add(" ", a[:start]...)
	x, y := a[start:len(a)-end], b[start:len(b)-end]
	i, j := 0, 0
	if len(x) > 0 && len(y) > 0 && len(x) <= maxDiffCells/len(y) {
		// common[i][j] is the length of the common subsequence of x[i:] and y[j:].
		common := make([][]int32, len(x)+1)
		for k := range common {
			common[k] = make([]int32, len(y)+1)
		}
		for i := len(x) - 1; i >= 0; i-- {
			for j := len(y) - 1; j >= 0; j-- {
				if x[i] == y[j] {
					common[i][j] = common[i+1][j+1] + 1
				} else {
					common[i][j] = max(common[i+1][j], common[i][j+1])
				}
			}
		}
		for i < len(x) && j < len(y) {
			switch {
			case x[i] == y[j]:
				add(" ", x[i])
				i++
				j++
			case common[i+1][j] >= common[i][j+1]:
				add("-", x[i])
				i++
			default:
				add("+", y[j])
				j++
			}
		}
	}
	add("-", x[i:]...)
	add("+", y[j:]...)
	add(" ", a[len(a)-end:]...)
	return out
}

// withContext keeps the changed lines and a few around them.
func withContext(lines []diffLine) []diffLine {
	keep := make([]bool, len(lines))
	for i, l := range lines {
		if l.Op != " " {
			for k := max(0, i-diffContext); k <= min(len(lines)-1, i+diffContext); k++ {
				keep[k] = true
			}
		}
	}
	out := []diffLine{}
	gap := false
	for i, l := range lines {
		if !keep[i] {
			gap = true
			continue
		}
		if gap {
			out = append(out, diffLine{Op: "@", Text: "…"})
			gap = false
		}
		out = append(out, l)
	}
	return out
}

func (e *editor) routes(api *http.ServeMux) {
	number := func(w http.ResponseWriter, r *http.Request) (int, bool) {
		n, err := strconv.Atoi(r.PathValue("version"))
		if err != nil || n < 1 {
			http.Error(w, "version must be a positive number", http.StatusBadRequest)
			return 0, false
		}
		return n, true
	}
	failed := func(w http.ResponseWriter, err error) {
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "no such version", http.StatusNotFound)
			return
		}
		http.Error(w, "read saved versions: "+err.Error(), http.StatusInternalServerError)
	}
	api.HandleFunc("GET /api/v1/config/versions", func(w http.ResponseWriter, r *http.Request) {
		list, err := e.versions()
		if err != nil {
			failed(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"versions": list})
	})
	api.HandleFunc("GET /api/v1/config/versions/{version}/diff", func(w http.ResponseWriter, r *http.Request) {
		n, ok := number(w, r)
		if !ok {
			return
		}
		from, lines, err := e.diff(n)
		if err != nil {
			failed(w, err)
			return
		}
		// Viewers see the digits masked, as in the number preview.
		if role(r) != "editor" {
			for i := range lines {
				lines[i].Text = maskDigits(lines[i].Text)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"from": from, "to": n, "lines": lines})
	})
	api.HandleFunc("POST /api/v1/config/rollback/{version}", func(w http.ResponseWriter, r *http.Request) {
		if !requireEditor(w, r) {
			return
		}
		n, ok := number(w, r)
		if !ok {
			return
		}
		old, err := e.readVersion(n)
		if err != nil {
			failed(w, err)
			return
		}
		data := []byte(old.YAML)
		v := validateYAML(data)
		if !v.OK {
			writeJSON(w, http.StatusBadRequest, v)
			return
		}
		status, result := e.apply(data, v, fmt.Sprintf("restored v%d", n))
		writeJSON(w, status, result)
	})
}
