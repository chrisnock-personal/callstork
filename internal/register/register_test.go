package register

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// fakeRegistrar is an in-process registrar: no sockets, no carrier and no
// network. It challenges, accepts, expires or rejects REGISTERs as instructed.
type fakeRegistrar struct {
	mu       sync.Mutex
	requests []*sip.Request
	script   []func(*sip.Request) (*sip.Response, error)
}

func (f *fakeRegistrar) Do(_ context.Context, req *sip.Request, opts ...sipgo.ClientRequestOption) (*sip.Response, error) {
	// The real sender adds a Via; the fake applies only our Laddr option so no
	// sipgo client internals are needed.
	if len(opts) > 1 {
		if err := opts[1](&sipgo.Client{}, req); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	f.requests = append(f.requests, req.Clone())
	i := len(f.requests) - 1
	f.mu.Unlock()
	if i >= len(f.script) {
		i = len(f.script) - 1
	}
	if i < 0 {
		return nil, errors.New("no fake response")
	}
	return f.script[i](req)
}

func (f *fakeRegistrar) sent() []*sip.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*sip.Request(nil), f.requests...)
}

func challengeResponse(req *sip.Request, code int, header, value string) *sip.Response {
	res := sip.NewResponseFromRequest(req, code, "", nil)
	res.AppendHeader(sip.NewHeader(header, value))
	return res
}

func testConfig() Config {
	return Config{
		Peer: "itsp", Registrar: "sip:registrar.example:5061;transport=tls",
		Username: "1234567", PasswordEnv: "CALLSTORK_TEST_PASSWORD",
		Expires: 600 * time.Second, ContactUser: "callstork", Transport: "tls",
		Hostname: "192.0.2.10", Laddr: sip.Addr{IP: []byte{}, Port: 5060},
	}
}

func TestRegisterDigestChallenge(t *testing.T) {
	t.Setenv("CALLSTORK_TEST_PASSWORD", "Circle Of Life")
	f := &fakeRegistrar{script: []func(*sip.Request) (*sip.Response, error){
		func(req *sip.Request) (*sip.Response, error) {
			return challengeResponse(req, 401, "WWW-Authenticate",
				`Digest realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth", algorithm=MD5`), nil
		},
		func(req *sip.Request) (*sip.Response, error) {
			res := sip.NewResponseFromRequest(req, 200, "OK", nil)
			res.AppendHeader(sip.NewHeader("Expires", "300"))
			return res, nil
		},
	}}
	c := New(testConfig(), f, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	granted, err := c.registerOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if granted != 300 {
		t.Fatalf("granted %d, want 300", granted)
	}
	reqs := f.sent()
	if len(reqs) != 2 {
		t.Fatalf("sent %d REGISTERs, want 2", len(reqs))
	}
	first, retry := reqs[0], reqs[1]
	if first.GetHeader("Authorization") != nil {
		t.Error("first REGISTER must not carry credentials")
	}
	if first.CSeq().SeqNo != 1 || retry.CSeq().SeqNo != 2 {
		t.Errorf("CSeq %d then %d, want 1 then 2", first.CSeq().SeqNo, retry.CSeq().SeqNo)
	}
	if first.CallID().Value() != retry.CallID().Value() {
		t.Error("challenge retry must keep the Call-ID")
	}
	if first.Recipient.String() != "sip:registrar.example:5061;transport=tls" ||
		first.Destination() != "registrar.example:5061" || first.Transport() != "tls" {
		t.Errorf("destination/transport: %s %s %s", first.Recipient.String(), first.Destination(), first.Transport())
	}
	if c := retry.Contact(); c == nil || c.Address.User != "callstork" || c.Params.GetOr("expires", "") != "600" {
		t.Errorf("contact: %+v", c)
	}
	auth := retry.GetHeader("Authorization")
	if auth == nil {
		t.Fatal("retry has no Authorization header")
	}
	// A fresh cnonce is generated per challenge, so verify the response
	// against the cnonce that was actually sent.
	if !strings.Contains(auth.Value(), `username="1234567"`) || !strings.Contains(auth.Value(), "algorithm=MD5") {
		t.Errorf("authorization: %s", auth.Value())
	}
	params, err := splitParams(strings.TrimPrefix(auth.Value(), "Digest "))
	if err != nil {
		t.Fatal(err)
	}
	if params["cnonce"] == "" {
		t.Fatalf("no cnonce in %s", auth.Value())
	}
	computed := Authorization(Challenge{
		Realm: params["realm"], Nonce: params["nonce"], Algorithm: params["algorithm"], QOP: params["qop"],
	}, "1234567", "Circle Of Life", "REGISTER", params["uri"], params["cnonce"], params["nc"])
	if computed != auth.Value() {
		t.Errorf("response mismatch:\n got %s\nwant %s", auth.Value(), computed)
	}
}

func TestRegisterProxyChallengeAndRejection(t *testing.T) {
	t.Setenv("CALLSTORK_TEST_PASSWORD", "secret")
	cfg := testConfig()
	cfg.Expires = 60 * time.Second

	f := &fakeRegistrar{script: []func(*sip.Request) (*sip.Response, error){
		func(req *sip.Request) (*sip.Response, error) {
			return challengeResponse(req, 407, "Proxy-Authenticate",
				`Digest realm="proxy.example", nonce="n", algorithm=SHA-256`), nil
		},
		func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, 200, "OK", nil), nil
		},
		func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, 403, "Forbidden", nil), nil
		},
	}}
	c := New(cfg, f, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if _, err := c.registerOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	retry := f.sent()[1]
	if retry.GetHeader("Proxy-Authorization") == nil {
		t.Fatal("407 must be answered with Proxy-Authorization")
	}
	if !strings.Contains(retry.GetHeader("Proxy-Authorization").Value(), "algorithm=SHA-256") {
		t.Errorf("wrong algorithm: %s", retry.GetHeader("Proxy-Authorization").Value())
	}
	if _, err := c.registerOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("403 should fail, got %v", err)
	}
}

func TestRegisterOutboundProxyAndTransport(t *testing.T) {
	t.Setenv("CALLSTORK_TEST_PASSWORD", "secret")
	cfg := testConfig()
	cfg.OutboundProxy = "sip:proxy.example:5070;transport=udp"
	cfg.Transport = "udp"
	f := &fakeRegistrar{script: []func(*sip.Request) (*sip.Response, error){
		func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, 200, "OK", nil), nil
		},
	}}
	c := New(cfg, f, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if _, err := c.registerOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	req := f.sent()[0]
	if req.Destination() != "proxy.example:5070" || req.Transport() != "udp" {
		t.Errorf("destination/transport: %s %s", req.Destination(), req.Transport())
	}
	route := req.GetHeader("Route")
	if route == nil || route.Value() != "<sip:proxy.example:5070;transport=udp;lr>" {
		t.Errorf("route: %v", route)
	}
	if req.Laddr.Port != 5060 {
		t.Errorf("UDP REGISTER must bind the peer socket, got %d", req.Laddr.Port)
	}
}

func TestRegisterFailsWhenPasswordEnvMissing(t *testing.T) {
	t.Setenv("CALLSTORK_TEST_MISSING", "")
	os.Unsetenv("CALLSTORK_TEST_MISSING")
	cfg := testConfig()
	cfg.PasswordEnv = "CALLSTORK_TEST_MISSING"
	f := &fakeRegistrar{script: []func(*sip.Request) (*sip.Response, error){
		func(req *sip.Request) (*sip.Response, error) {
			return challengeResponse(req, 401, "WWW-Authenticate", `Digest realm="r", nonce="n"`), nil
		},
	}}
	c := New(cfg, f, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	_, err := c.registerOnce(context.Background())
	if err == nil || !strings.Contains(err.Error(), "password_env") {
		t.Fatalf("want a missing-password_env error, got %v", err)
	}
	if len(f.sent()) != 1 {
		t.Fatalf("must not retry without credentials, sent %d", len(f.sent()))
	}
}

// Security review #26: the password comes from the environment and must never
// reach the status JSON, check/test output or normal logs. The Digest response
// hash in --trace is a separate, documented exception; Run's own records must
// not contain either.
func TestDigestSecretIsNotReported(t *testing.T) {
	const password = "CircleOfLife-DoNotLog-93fa"
	t.Setenv("CALLSTORK_TEST_PASSWORD", password)
	cfg := testConfig()
	cfg.Backoff = 5 * time.Millisecond
	cfg.Refresh = time.Hour
	f := &fakeRegistrar{script: []func(*sip.Request) (*sip.Response, error){
		func(req *sip.Request) (*sip.Response, error) {
			return challengeResponse(req, 401, "WWW-Authenticate",
				`Digest realm="r", nonce="n", qop="auth", algorithm=MD5`), nil
		},
		func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, 403, "Forbidden", nil), nil
		},
	}}
	var logs bytes.Buffer
	var mu sync.Mutex
	var statuses []Status
	c := New(cfg, f, slog.New(slog.NewTextHandler(&logs, nil)), func(s Status) {
		mu.Lock()
		statuses = append(statuses, s)
		mu.Unlock()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	reqs := f.sent()
	if len(reqs) < 2 {
		t.Fatalf("want a challenged retry, got %d REGISTERs", len(reqs))
	}
	auth := reqs[1].GetHeader("Authorization")
	if auth == nil || !strings.Contains(auth.Value(), "response=") {
		t.Fatalf("retry has no digest response header: %v", auth)
	}
	mu.Lock()
	reported, _ := json.Marshal(statuses)
	mu.Unlock()
	if len(statuses) == 0 {
		t.Fatal("no status changes were reported")
	}
	for _, blob := range []string{string(reported), logs.String()} {
		if strings.Contains(blob, password) {
			t.Errorf("password leaked into a status/log record: %s", blob)
		}
		if strings.Contains(blob, auth.Value()) {
			t.Errorf("Authorization header leaked into a status/log record: %s", blob)
		}
	}
}

func TestRegisterRunRetriesAndReportsStatus(t *testing.T) {
	t.Setenv("CALLSTORK_TEST_PASSWORD", "secret")
	cfg := testConfig()
	cfg.Backoff = 5 * time.Millisecond
	cfg.Refresh = 50 * time.Millisecond
	cfg.Expires = 60 * time.Second
	f := &fakeRegistrar{script: []func(*sip.Request) (*sip.Response, error){
		func(req *sip.Request) (*sip.Response, error) { return nil, errors.New("network down") },
		func(req *sip.Request) (*sip.Response, error) {
			return sip.NewResponseFromRequest(req, 200, "OK", nil), nil
		},
	}}
	statuses := make(chan Status, 16)
	c := New(cfg, f, slog.New(slog.NewTextHandler(io.Discard, nil)),
		func(s Status) { statuses <- s })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	seen := map[string]bool{}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !seen["registered"] {
		select {
		case s := <-statuses:
			seen[s.State] = true
			if s.State == "failing" && s.LastError == "" {
				t.Fatal("failing status has no last error")
			}
		case <-time.After(10 * time.Millisecond):
		}
	}
	if !seen["failing"] || !seen["registered"] {
		t.Fatalf("states seen: %v", seen)
	}
	if got := c.Status(); got.State != "registered" || got.Expires != 60 || got.LastError != "" {
		t.Fatalf("final status: %+v", got)
	}
	cancel()
	if len(f.sent()) < 2 {
		t.Fatalf("expected at least two attempts, got %d", len(f.sent()))
	}
}
