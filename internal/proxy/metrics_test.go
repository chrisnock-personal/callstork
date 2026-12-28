package proxy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

func udp(t *testing.T) (*net.UDPConn, int) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).Port
}

// busy answers every INVITE with 486 Busy Here.
func busy(c *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg, err := sip.ParseMessage(append([]byte(nil), buf[:n]...))
		if req, ok := msg.(*sip.Request); err == nil && ok && req.Method == sip.INVITE {
			res := sip.NewResponseFromRequest(req, 486, "Busy Here", nil)
			_, _ = c.WriteToUDP([]byte(res.String()), from)
		}
	}
}

func TestMetricsBeforeAnyCall(t *testing.T) {
	p := &Proxy{state: NewState()}
	p.rt.Store(compile(t, strings.Replace(lab, "%LAN%", "6060", 1)))
	var b strings.Builder
	p.WriteMetrics(&b)
	if !strings.Contains(b.String(), "callstork_member_up{") {
		t.Errorf("no member gauge:\n%s", b.String())
	}
	for _, absent := range []string{"calls_total", "failovers_total", "setup_seconds", "registration_state"} {
		if strings.Contains(b.String(), absent) {
			t.Errorf("%s written with no value:\n%s", absent, b.String())
		}
	}
}

func TestMetricsLabelEscaping(t *testing.T) {
	got := labels("rule", "a\"b\\c\nd")
	if want := `{rule="a\"b\\c\nd"}`; got != want {
		t.Errorf("labels = %s, want %s", got, want)
	}
}

// A silent first member and a busy second one: one failover, one call, counted
// once, kept across a reload, and no number anywhere in the output.
func TestMetricsCountACallWithFailover(t *testing.T) {
	_, silent := udp(t)
	second, busyPort := udp(t)
	go busy(second)
	leaf, leafPort := udp(t)
	leaf.Close()
	cfg := fmt.Sprintf(`
version: 1
defaults: { attempt_timeout: 200ms, setup_deadline: 5s }
listen:
  peer: { address: 127.0.0.1, port: %[1]d }
  lan:  { address: 127.0.0.1, port: %[1]d }
peers:
  - { name: uac, allow: [127.0.0.0/8], match_field: request_uri_user }
rules:
  - name: dids
    match: { number: '^(\d+)$' }
    action: { pool: pbx }
pools:
  pbx:
    strategy: first-available
    members:
      - { uri: 'sip:127.0.0.1:%[2]d', priority: 9 }
      - { uri: 'sip:127.0.0.1:%[3]d', priority: 1 }
`, leafPort, silent, busyPort)
	rt := compile(t, cfg)
	p, err := New(rt, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	caller, callerPort := udp(t)
	number := "447700900123"
	invite := fmt.Sprintf("INVITE sip:%[1]s@127.0.0.1:%[2]d SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP 127.0.0.1:%[3]d;branch=z9hG4bK-metrics\r\n"+
		"From: <sip:07700900456@127.0.0.1>;tag=a\r\nTo: <sip:%[1]s@127.0.0.1>\r\n"+
		"Call-ID: metrics-call\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n"+
		"Contact: <sip:07700900456@127.0.0.1:%[3]d>\r\nContent-Length: 0\r\n\r\n", number, leafPort, callerPort)

	text := func() string {
		var b strings.Builder
		p.WriteMetrics(&b)
		return b.String()
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(text(), "callstork_calls_total") {
		if time.Now().After(deadline) {
			t.Fatalf("no call counted:\n%s", text())
		}
		// Resent until the listener is up; retransmissions are the same call.
		if _, err := caller.WriteToUDP([]byte(invite), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: leafPort}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := p.Reload(compile(t, cfg)); err != nil {
		t.Fatal(err)
	}
	out := text()
	for _, want := range []string{
		`callstork_calls_total{rule="dids",result="rejected"} 1`,
		fmt.Sprintf(`callstork_failovers_total{pool="pbx",member="127.0.0.1:%d",reason="timeout"} 1`, silent),
		`callstork_setup_seconds_bucket{le="+Inf"} 1`,
		`callstork_setup_seconds_count 1`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "7700900") || strings.Contains(out, "metrics-call") {
		t.Errorf("a number or Call-ID is in the output:\n%s", out)
	}
}
