package testcmd

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/chrisnock-personal/callstork/internal/config"
	"github.com/chrisnock-personal/callstork/internal/proxy"
)

func TestDryRunExampleConfigExplainsEveryRule(t *testing.T) {
	rt, err := CompileForTest("../../config/example.yaml")
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	d, err := Decide(rt, Options{Number: "447700900999", Peer: "lab-uac"})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if d.Rule != "lab-failover" {
		t.Errorf("rule = %q, want lab-failover", d.Rule)
	}
	if len(d.Rules) != 3 {
		t.Fatalf("explained %d rules, want all 3", len(d.Rules))
	}
	if !d.Rules[0].Matched {
		t.Error("first rule should be marked matched")
	}
	for _, i := range []int{1, 2} {
		if len(d.Rules[i].Reasons) == 0 {
			t.Errorf("rule %q has no explanation", d.Rules[i].Name)
		}
	}
	if got := strings.Join(d.Rules[2].Reasons, " "); !strings.Contains(got, "not reached") {
		t.Errorf("later rule should say it was not reached: %q", got)
	}
	if d.RequestURI != "sip:07700900999@127.0.0.1:5071" {
		t.Errorf("request_uri = %q", d.RequestURI)
	}
	if got, want := strings.Join(d.Members, ", "), "127.0.0.1:5071, 127.0.0.1:5072"; got != want {
		t.Errorf("members = %q, want %q", got, want)
	}
	var out bytes.Buffer
	d.Write(&out)
	for _, name := range []string{"lab-failover", "test-line", "inbound-dids"} {
		if !strings.Contains(out.String(), name) {
			t.Errorf("dry run output does not explain %q:\n%s", name, out.String())
		}
	}
	if !strings.Contains(out.String(), "no packets sent") {
		t.Error("dry run must say that no packets were sent")
	}
}

func TestDryRunToUserPeer(t *testing.T) {
	rt, err := CompileForTest("../../config/example.yaml")
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	d, err := Decide(rt, Options{Number: "1000", Peer: "itsp", ToUser: "+447700900123"})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	if d.Normalised != "447700900123" {
		t.Errorf("normalised = %q, want the To user with '+' stripped", d.Normalised)
	}
	if d.Rule != "test-line" || d.RequestURI != "sip:127.0.0.1:5072" {
		t.Errorf("rule/URI = %q / %q", d.Rule, d.RequestURI)
	}
}

const optionalTermsConfig = `version: 1
listen:
  peer: { address: 127.0.0.1, port: 5060 }
  lan:  { address: 127.0.0.1, port: 5060 }
peers:
  - name: lab
    allow: [127.0.0.0/8]
rules:
  - name: host-rule
    match:
      methods: [INVITE]
      number: '^44(\d+)$'
      to_host: '^pbx\.example$'
      from_user: '^gw-'
    action: { target: 'sip:${1}@example.invalid' }
`

func TestDryRunOptionalRuleTerms(t *testing.T) {
	cfg, diags := config.Parse([]byte(optionalTermsConfig))
	for _, d := range diags {
		if d.Severity == config.Error {
			t.Fatalf("parse test config: %s", d)
		}
	}
	rt, err := proxy.Compile(cfg)
	if err != nil {
		t.Fatalf("compile test config: %v", err)
	}
	matched, err := Decide(rt, Options{Number: "447700900999", ToHost: "pbx.example", FromUser: "gw-1"})
	if err != nil {
		t.Fatalf("decide matching: %v", err)
	}
	if matched.Rule != "host-rule" {
		t.Errorf("rule = %q, want host-rule", matched.Rule)
	}
	missed, err := Decide(rt, Options{Number: "447700900999", ToHost: "other.example", FromUser: "gw-1"})
	if err != nil {
		t.Fatalf("decide missing: %v", err)
	}
	if missed.Rule != "" {
		t.Errorf("rule = %q, want no match", missed.Rule)
	}
	if got := strings.Join(missed.Rules[0].Reasons, " "); !strings.Contains(got, "to_host") {
		t.Errorf("reason should name to_host: %q", got)
	}
}

func TestNumbersTable(t *testing.T) {
	rt, err := CompileForTest("../../config/example.yaml")
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	cases, err := ReadNumbers("../../tests/numbers.yaml")
	if err != nil {
		t.Fatalf("read numbers: %v", err)
	}
	var out bytes.Buffer
	if err := CheckNumbers(rt, cases, &out); err != nil {
		t.Fatalf("number cases failed:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "5 number case(s) passed, 0 failed") {
		t.Errorf("unexpected summary:\n%s", out.String())
	}
}

func TestWithLANPort(t *testing.T) {
	path, err := withLANPort("../../tests/leaf-lab.yaml", 6061)
	if err != nil {
		t.Fatalf("override LAN port: %v", err)
	}
	defer os.Remove(path)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "port: 6061") {
		t.Errorf("overridden config has no LAN port 6061:\n%s", data)
	}
	rt, err := proxy.Compile(mustConfig(t, string(data)))
	if err != nil {
		t.Fatalf("compile overridden config: %v", err)
	}
	if rt.LAN.Port != 6061 || rt.Peer.Port != 6060 {
		t.Errorf("ports = peer %d, lan %d", rt.Peer.Port, rt.LAN.Port)
	}
}

func mustConfig(t *testing.T, yaml string) *config.Config {
	t.Helper()
	cfg, diags := config.Parse([]byte(yaml))
	for _, d := range diags {
		if d.Severity == config.Error {
			t.Fatalf("parse config: %s", d)
		}
	}
	return cfg
}

func TestShellQuote(t *testing.T) {
	if got, want := shellQuote("/tmp/a'b"), `'/tmp/a'\''b'`; got != want {
		t.Errorf("shellQuote = %q, want %q", got, want)
	}
}
