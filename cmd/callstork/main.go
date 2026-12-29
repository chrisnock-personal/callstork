// Command callstork is the CallStork inbound SIP dispatcher. Phase 1 starts
// with `check`, which validates a config file without sending any SIP.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/chrisnock-personal/callstork/internal/config"
	"github.com/chrisnock-personal/callstork/internal/proxy"
	"github.com/chrisnock-personal/callstork/internal/register"
	"github.com/chrisnock-personal/callstork/internal/testcmd"
	"github.com/chrisnock-personal/callstork/internal/webui"
	"github.com/emiago/sipgo/sip"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

const usage = `Usage:
  callstork check [--json] [--strict] <config.yaml>
  callstork test [--peer name|--from addr] [--to-host host] [--from-user user]
                 [--to-user user] <config.yaml> <number>
  callstork test [--numbers file.yaml] <config.yaml>
  callstork test [--scenarios dir] [--harness path] [--out dir]
                 [--lan-port port] [--binary path] <config.yaml>
  callstork run [--trace] [--web-listen addr] [--web-token-env NAME]
                [--web-editor-token-env NAME] [--metrics-listen addr]
                <config.yaml>
  callstork version

check validates a config file and reports every problem as
file:line:column: severity: message. Exit status: 0 when there are no errors
(warnings allowed), 1 when there are errors (or warnings with --strict),
2 when the file can't be read or the command is wrong.

test with a number is a packet-free dry run: it explains every rule, the
normalised number, the rewritten Request-URI, the pool and member order. With
--numbers it runs a YAML table of number -> expected rule / Request-URI cases.
With --scenarios it starts the binary for each JSON wire scenario and reports
PASS/FAIL/SKIP, including the restart and reload hooks. Exit status: 0 on
success, 1 on a failed test, 2 on bad flags or a file that can't be read.

run starts the proxy. It refuses a config with errors. SIGHUP reloads the
config (rules, peers, pools) without dropping calls; SIGINT or SIGTERM stops
it. --trace logs every SIP message sent and received, including Digest
credentials; use it only for short local debugging sessions.

--web-listen starts the read-only web UI on addr (for example 127.0.0.1:8080).
It requires a bearer token from the environment variable named by
--web-token-env (default CALLSTORK_UI_TOKEN); without one, run refuses to
start the UI. The UI is disabled unless --web-listen is given.

--metrics-listen serves Prometheus metrics at /metrics on addr, without a
token: bind it to localhost or a monitoring network. It is off unless given.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "check":
		return check(args[1:], stdout, stderr)
	case "test":
		return test(args[1:], stdout, stderr)
	case "run":
		return serve(args[1:], stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "callstork", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "callstork: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func check(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the problems as JSON")
	strict := fs.Bool("strict", false, "treat warnings as errors")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	path := fs.Arg(0)
	cfg, diags, err := config.Load(path)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			fmt.Fprintf(stderr, "callstork: %s: %v\n", path, pe.Err)
		} else {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
		}
		return 2
	}
	if cfg != nil {
		diags = append(diags, config.Check(cfg)...)
	}

	errs, warns := 0, 0
	for _, d := range diags {
		if d.Severity == config.Error {
			errs++
		} else {
			warns++
		}
	}
	regs := proxy.ConfiguredRegistrationsFromConfig(cfg)
	if *asJSON {
		out := struct {
			File          string            `json:"file"`
			Errors        int               `json:"errors"`
			Warnings      int               `json:"warnings"`
			Problems      []config.Diag     `json:"problems"`
			Registrations []register.Status `json:"registrations"`
		}{path, errs, warns, diags, regs}
		if out.Problems == nil {
			out.Problems = []config.Diag{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		for _, d := range diags {
			fmt.Fprintf(stdout, "%s:%s\n", path, d)
		}
		fmt.Fprintf(stdout, "%s: %d error(s), %d warning(s)\n", path, errs, warns)
		for _, r := range regs {
			fmt.Fprintf(stdout, "registration: peer=%s registrar=%s state=%s\n",
				r.Peer, r.Registrar, r.State)
		}
	}
	if errs > 0 || (*strict && warns > 0) {
		return 1
	}
	return 0
}

// test is the dry run, the number table and the wire-suite runner.
func test(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	peer := fs.String("peer", "", "choose a peer by name")
	fromIP := fs.String("from", "", "choose a peer by caller IP or host:port")
	toHost := fs.String("to-host", "", "host in the To header")
	fromUser := fs.String("from-user", "", "user in the From header")
	toUser := fs.String("to-user", "", "user in the To header (match_field: to_user)")
	numbers := fs.String("numbers", "", "run a YAML table of number cases")
	scenarios := fs.String("scenarios", "", "run the JSON wire scenarios in this directory")
	harness := fs.String("harness", "", "path to run_scenario.py (default: beside --scenarios)")
	outDir := fs.String("out", "out/callstork-test", "directory for wire traces and leaf logs")
	lanPort := fs.Int("lan-port", 0, "override listen.lan.port (use 6061 for double Record-Route)")
	binary := fs.String("binary", "", "callstork binary to test (default: this executable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	configPath := fs.Arg(0)
	modes := 0
	if fs.NArg() == 2 {
		modes++
	}
	if *numbers != "" {
		modes++
	}
	if *scenarios != "" {
		modes++
	}
	if modes != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}

	switch {
	case fs.NArg() == 2:
		rt, err := testcmd.CompileForTest(configPath)
		if err != nil {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
			return 1
		}
		decision, err := testcmd.Decide(rt, testcmd.Options{
			Number: fs.Arg(1), Peer: *peer, From: *fromIP, ToHost: *toHost,
			FromUser: *fromUser, ToUser: *toUser,
		})
		if err != nil {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
			return 1
		}
		decision.Write(stdout)
		return 0

	case *numbers != "":
		rt, err := testcmd.CompileForTest(configPath)
		if err != nil {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
			return 1
		}
		cases, err := testcmd.ReadNumbers(*numbers)
		if err != nil {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
			return 2
		}
		if err := testcmd.CheckNumbers(rt, cases, stdout); err != nil {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
			return 1
		}
		return 0

	default:
		dir := *outDir
		if dir == "" {
			dir = "out/callstork-test"
		}
		err := testcmd.RunScenarios(testcmd.ScenarioOptions{
			Config: configPath, Scenarios: *scenarios, Harness: *harness,
			Out: dir, Binary: *binary, LANPort: *lanPort,
		}, stdout)
		if err != nil {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
			return 1
		}
		return 0
	}
}

// load reads, checks and compiles a config, printing any problems.
func load(path string, stderr io.Writer) (*proxy.Runtime, error) {
	cfg, diags, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if cfg != nil {
		diags = append(diags, config.Check(cfg)...)
	}
	errs := 0
	for _, d := range diags {
		fmt.Fprintf(stderr, "%s:%s\n", path, d)
		if d.Severity == config.Error {
			errs++
		}
	}
	if errs > 0 {
		return nil, fmt.Errorf("%s has %d error(s)", path, errs)
	}
	return proxy.Compile(cfg)
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	trace := fs.Bool("trace", false, "log every SIP message (includes Digest credentials; local debugging only)")
	webListen := fs.String("web-listen", "", "listen address for the web UI (empty disables it)")
	webTokenEnv := fs.String("web-token-env", "CALLSTORK_UI_TOKEN", "environment variable holding the web UI view bearer token")
	webEditorEnv := fs.String("web-editor-token-env", "CALLSTORK_UI_EDITOR_TOKEN", "environment variable holding the web UI edit bearer token (empty disables editing)")
	metricsListen := fs.String("metrics-listen", "", "listen address for /metrics, unauthenticated: use localhost or a monitoring network (empty disables it)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	path := fs.Arg(0)
	level := slog.LevelInfo
	if *trace {
		level = slog.LevelDebug
		sip.SIPDebug = true
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	sipLevel := slog.LevelWarn
	if *trace {
		sipLevel = slog.LevelDebug
	}
	sip.SetDefaultLogger(slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: sipLevel})))

	rt, err := load(path, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "callstork: %v\n", err)
		return 1
	}
	p, err := proxy.New(rt, log)
	if err != nil {
		fmt.Fprintf(stderr, "callstork: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// SIGHUP and an Apply from the web UI share one lock: a reload must never
	// read a file halfway through an atomic replace.
	var reloadMu sync.Mutex
	reloadFromFile := func(source string) error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		rt, err := load(path, stderr)
		if err == nil {
			err = p.Reload(rt)
		}
		if err != nil {
			log.Error("reload refused; still running the previous config", "error", err, "source", source)
			return err
		}
		log.Info("config reloaded", "file", path, "source", source)
		return nil
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			_ = reloadFromFile("SIGHUP")
		}
	}()
	var web *http.Server
	if *webListen != "" {
		token := os.Getenv(*webTokenEnv)
		if token == "" {
			fmt.Fprintf(stderr, "callstork: %s is empty; set a web UI view token\n", *webTokenEnv)
			return 1
		}
		editorToken := os.Getenv(*webEditorEnv)
		if editorToken == "" {
			log.Info("web UI config editing disabled", "env", *webEditorEnv)
		}
		handler, err := webui.New(webui.Options{
			Snapshot: p.Snapshot, Calls: p.RecentCalls, Ladder: p.CallLadder,
			Token: token, EditorToken: editorToken,
			Path: path, Reload: func() error { return reloadFromFile("web UI") },
		})
		if err != nil {
			fmt.Fprintf(stderr, "callstork: %v\n", err)
			return 1
		}
		ln, err := net.Listen("tcp", *webListen)
		if err != nil {
			fmt.Fprintf(stderr, "callstork: web UI %s: %v\n", *webListen, err)
			return 1
		}
		web = &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := web.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("web UI stopped", "error", err)
			}
		}()
		log.Info("web UI listening", "address", *webListen)
		if !loopbackAddr(*webListen) {
			log.Warn("web UI is plain HTTP and carries bearer tokens; bind it to 127.0.0.1 or a trusted network only",
				"address", *webListen)
		}
	}
	if *metricsListen != "" {
		ln, err := net.Listen("tcp", *metricsListen)
		if err != nil {
			fmt.Fprintf(stderr, "callstork: metrics %s: %v\n", *metricsListen, err)
			return 1
		}
		srv := &http.Server{Handler: metricsHandler(p.WriteMetrics), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
		defer srv.Close()
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("metrics stopped", "error", err)
			}
		}()
		log.Info("metrics listening", "address", ln.Addr().String())
	}
	if err := p.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "callstork: %v\n", err)
		return 1
	}
	if web != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := web.Shutdown(shutdownCtx); err != nil {
			log.Error("web UI shutdown", "error", err)
		}
	}
	return 0
}

// metricsHandler serves GET /metrics and nothing else.
func metricsHandler(write func(io.Writer)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		// Buffered so a slow reader never holds the proxy's locks.
		var b bytes.Buffer
		write(&b)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(b.Bytes())
	})
	return mux
}
