package testcmd

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/chrisnock-personal/callstork/internal/config"
	"gopkg.in/yaml.v3"
)

// ScenarioOptions describes one run of the JSON wire scenarios against this
// binary. The Python harness supplies the fake UAC and PBXs, so the scenario
// format stays compatible with the Kamailio reference suite.
type ScenarioOptions struct {
	Config    string // config for the leaf process
	Scenarios string // directory of *.json scenarios
	Harness   string // optional path to run_scenario.py
	Out       string // directory for traces, summaries and leaf logs
	Binary    string // optional path to the callstork binary
	LANPort   int    // 0 = use the config; otherwise override listen.lan.port
}

// RunScenarios starts a fresh leaf for each scenario and reports PASS, FAIL
// or SKIP, including the restart and reload hooks the two lifecycle
// scenarios need. It returns an error if any scenario failed.
func RunScenarios(o ScenarioOptions, out io.Writer) error {
	cfg, diags, err := config.Load(o.Config)
	if err != nil {
		return err
	}
	if cfg == nil {
		return fmt.Errorf("%s: invalid config", o.Config)
	}
	var problems []string
	for _, d := range append(diags, config.Check(cfg)...) {
		if d.Severity == config.Error {
			problems = append(problems, d.String())
		}
	}
	if len(problems) != 0 {
		return fmt.Errorf("%s has %d error(s): %s", o.Config, len(problems), strings.Join(problems, "; "))
	}

	addr := cfg.Listen.Peer.Address.V
	if ip, err := netip.ParseAddr(addr); err == nil && ip.IsUnspecified() {
		addr = cfg.Listen.Peer.Advertise.V
	}
	if addr == "" {
		return fmt.Errorf("listen.peer.address must name a reachable IP; set listen.peer.advertise if it is unspecified")
	}
	leaf := netJoin(addr, cfg.Listen.Peer.Port.V)
	peerTransport := strings.ToLower(cfg.Listen.Peer.Transport.V)
	if peerTransport == "" {
		peerTransport = "udp"
	}
	lanTransport := strings.ToLower(cfg.Listen.LAN.Transport.V)
	if lanTransport == "" {
		lanTransport = "udp"
	}
	rr := 1
	if cfg.Listen.LAN.Address.V != cfg.Listen.Peer.Address.V ||
		cfg.Listen.LAN.Port.V != cfg.Listen.Peer.Port.V ||
		peerTransport != lanTransport || o.LANPort != 0 {
		rr = 2
	}
	runConfig := o.Config
	if o.LANPort != 0 {
		runConfig, err = withLANPort(o.Config, o.LANPort)
		if err != nil {
			return err
		}
		defer os.Remove(runConfig)
	}
	paths, err := filepath.Glob(filepath.Join(o.Scenarios, "*.json"))
	if err != nil || len(paths) == 0 {
		return fmt.Errorf("no scenario JSON files in %s", o.Scenarios)
	}
	sort.Strings(paths)
	harness := o.Harness
	if harness == "" {
		harness = filepath.Join(filepath.Dir(filepath.Clean(o.Scenarios)), "run_scenario.py")
	}
	if _, err := os.Stat(harness); err != nil {
		return fmt.Errorf("SIP harness %s: %w (use --harness)", harness, err)
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		return fmt.Errorf("wire scenarios need python3 on PATH: %w", err)
	}
	binary := o.Binary
	if binary == "" {
		if binary, err = os.Executable(); err != nil {
			return err
		}
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return err
	}
	runConfig, err = filepath.Abs(runConfig)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return err
	}

	if err := ensureRecordRouteSecret(); err != nil {
		return err
	}
	fails, skips := 0, 0
	for _, scenario := range paths {
		name := strings.TrimSuffix(filepath.Base(scenario), ".json")
		stateDir, err := os.MkdirTemp("", "callstork-test-")
		if err != nil {
			return err
		}
		logPath := filepath.Join(o.Out, name+".leaf.log")
		control, err := writeLeafControl(stateDir, binary, runConfig, logPath)
		if err != nil {
			os.RemoveAll(stateDir)
			return err
		}
		status, detail := runOneScenario(py, harness, control, scenario, o.Out, leaf, rr)
		_ = exec.Command("sh", control, "stop").Run()
		os.RemoveAll(stateDir)

		if status == "FAIL" {
			fails++
		} else if status == "SKIP" {
			skips++
		}
		fmt.Fprintf(out, "%s %s\n", status, name)
		if detail != "" {
			if len(detail) > 1000 {
				detail = detail[:1000] + "..."
			}
			fmt.Fprintf(out, "  %s\n  leaf log: %s\n", strings.ReplaceAll(detail, "\n", "\n  "), logPath)
		}
	}
	fmt.Fprintf(out, "%d scenario(s) failed, %d skipped\n", fails, skips)
	if fails != 0 {
		return fmt.Errorf("%d wire scenario(s) failed", fails)
	}
	return nil
}

// ensureRecordRouteSecret gives every leaf started in this run the same
// Record-Route signing key (#47). A restart inside a scenario must keep the
// key, or a call that is up loses its route. A key set by the caller wins.
func ensureRecordRouteSecret() error {
	if os.Getenv("CALLSTORK_RECORD_ROUTE_SECRET") != "" {
		return nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("record-route key: %w", err)
	}
	return os.Setenv("CALLSTORK_RECORD_ROUTE_SECRET", hex.EncodeToString(key))
}

func runOneScenario(py, harness, control, scenario, outDir, leaf string, rr int) (string, string) {
	start := exec.Command("sh", control, "start")
	if log, err := start.CombinedOutput(); err != nil {
		return "FAIL", fmt.Sprintf("leaf did not start: %v: %s", err, strings.TrimSpace(string(log)))
	}
	commands := map[string]string{
		"restart": "sh " + shellQuote(control) + " restart",
		"reload":  "sh " + shellQuote(control) + " reload",
	}
	args := []string{
		harness, "--leaf", leaf, "--scenario", scenario, "--out", outDir,
		"--expect-record-routes", strconv.Itoa(rr), "--quiet",
		"--restart-cmd", commands["restart"], "--reload-cmd", commands["reload"],
	}
	var buf bytes.Buffer
	run := exec.Command(py, args...)
	run.Stdout, run.Stderr = &buf, &buf
	err := run.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		return "FAIL", fmt.Sprintf("harness: %v", err)
	}
	detail := scenarioSummary(filepath.Join(outDir, strings.TrimSuffix(filepath.Base(scenario), ".json")+".summary.json"))
	if detail == "" {
		detail = strings.TrimSpace(buf.String())
	}
	switch code {
	case 0:
		return "PASS", ""
	case 77:
		return "SKIP", detail
	default:
		if detail == "" {
			detail = fmt.Sprintf("harness exited %d", code)
		}
		return "FAIL", detail
	}
}

func scenarioSummary(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var summary struct {
		Result  string   `json:"result"`
		Errors  []string `json:"errors"`
		Skipped string   `json:"skipped"`
	}
	if err := json.Unmarshal(data, &summary); err != nil {
		return ""
	}
	if summary.Skipped != "" {
		return summary.Skipped
	}
	return strings.Join(summary.Errors, "; ")
}

// writeLeafControl creates a small POSIX shell script the harness can call to
// reload or restart the leaf. The script keeps the process and its log in a
// private state directory so successive scenarios cannot interfere.
func writeLeafControl(dir, binary, config, log string) (string, error) {
	const script = `#!/bin/sh
state=STATE_DIR
bin=BINARY
cfg=CONFIG
log=LOG_FILE
count() {
  n=$(grep -c msg=listening "$log" 2>/dev/null || true)
  case "$n" in ''|*[!0-9]*) n=0 ;; esac
  echo "$n"
}
case "$1" in
  start)
    before=$(count)
    "$bin" run "$cfg" >> "$log" 2>&1 &
    echo $! > "$state/pid"
    i=0
    while [ $i -lt 50 ]; do
      now=$(count)
      [ "$now" -gt "$before" ] && break
      kill -0 "$(cat "$state/pid")" 2>/dev/null || break
      sleep 0.1
      i=$((i + 1))
    done
    ;;
  stop)
    pid=$(cat "$state/pid" 2>/dev/null || true)
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
      i=0
      while [ $i -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
        sleep 0.1
        i=$((i + 1))
      done
      if kill -0 "$pid" 2>/dev/null; then kill -9 "$pid" 2>/dev/null || true; fi
    fi
    ;;
  restart)
    "$0" stop
    "$0" start
    ;;
  reload)
    pid=$(cat "$state/pid" 2>/dev/null || true)
    if [ -n "$pid" ]; then kill -HUP "$pid" 2>/dev/null || true; fi
    sleep 0.3
    ;;
  *)
    echo "unknown leaf control command: $1" >&2
    exit 2
    ;;
esac
`
	s := strings.NewReplacer(
		"STATE_DIR", shellQuote(dir),
		"BINARY", shellQuote(binary),
		"CONFIG", shellQuote(config),
		"LOG_FILE", shellQuote(log),
	).Replace(script)
	path := filepath.Join(dir, "leaf.sh")
	if err := os.WriteFile(path, []byte(s), 0o755); err != nil {
		return "", err
	}
	return path, nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func netJoin(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// withLANPort writes a copy of the config with the LAN port overridden, so a
// double Record-Route run needs no second config file.
func withLANPort(path string, port int) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("%s: config is not a mapping", path)
	}
	listen := childValue(doc.Content[0], "listen")
	if listen == nil || listen.Kind != yaml.MappingNode {
		return "", fmt.Errorf("%s: no listen mapping", path)
	}
	lan := childValue(listen, "lan")
	if lan == nil || lan.Kind != yaml.MappingNode {
		return "", fmt.Errorf("%s: no listen.lan mapping", path)
	}
	portNode := childValue(lan, "port")
	if portNode == nil {
		return "", fmt.Errorf("%s: no listen.lan.port", path)
	}
	portNode.Value, portNode.Tag = strconv.Itoa(port), "!!int"
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp("", "callstork-test-*.yaml")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.Write(out); err != nil {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

func childValue(node *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}
