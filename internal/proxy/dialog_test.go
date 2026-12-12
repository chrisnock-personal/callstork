package proxy

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/emiago/sipgo/sip"
)

// Only in-dialog requests from an allowlisted peer or a LAN-side address that
// carry one of our own Route headers may be relayed. Every other source is
// stopped before a destination is chosen: see SECURITY.md's allowlist-first
// rule and Bob's review on #21.
func dialogTestProxy() *Proxy {
	rt := &Runtime{
		Peer:        Socket{Listen: "203.0.113.5:5060", Advertise: "203.0.113.5", Port: 5060},
		LAN:         Socket{Listen: "10.0.0.5:5061", Advertise: "10.0.0.5", Port: 5061},
		MaxForwards: 70,
		Peers: []Peer{{
			Name:     "carrier",
			Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		}},
		Pools: map[string]*Pool{"pbx": {
			Name:    "pbx",
			Members: []*Member{{URI: sip.Uri{Host: "10.0.0.12", Port: 5060}}},
		}},
	}
	p := &Proxy{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p.rt.Store(rt)
	p.peer.sock, p.lan.sock = rt.Peer, rt.LAN
	return p
}

func dialogTestRequest(t *testing.T, method sip.RequestMethod, toTag bool, route, source string) *sip.Request {
	t.Helper()
	to := "<sip:1000@10.0.0.12>"
	if toTag {
		to = "<sip:1000@10.0.0.12>;tag=forged"
	}
	raw := fmt.Sprintf("%s sip:1000@10.0.0.12 SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bK-dialog-%s\r\n"+
		"From: <sip:caller@198.51.100.7>;tag=from-tag\r\n"+
		"To: %s\r\n"+
		"Call-ID: dialog-test\r\n"+
		"CSeq: 1 %s\r\n"+
		"Max-Forwards: 69\r\n", method, method, to, method)
	if route != "" {
		raw += "Route: " + route + "\r\n"
	}
	raw += "Content-Length: 0\r\n\r\n"
	msg, err := sip.ParseMessage([]byte(raw))
	if err != nil {
		t.Fatalf("parse %s: %v", method, err)
	}
	req := msg.(*sip.Request)
	req.SetSource(source)
	return req
}

func TestDialogRouteRequiresDialogOurRouteAndKnownSource(t *testing.T) {
	ourRoute := "<sip:203.0.113.5:5060;lr>"
	foreignRoute := "<sip:192.0.2.200:5060;lr>"
	cases := []struct {
		name   string
		method sip.RequestMethod
		toTag  bool
		route  string
		source string
		want   routeOutcome
	}{
		{"forged in-dialog INVITE from stranger", sip.INVITE, true, ourRoute, "192.0.2.9:5060", refusePeer},
		{"in-dialog BYE from stranger", sip.BYE, true, ourRoute, "192.0.2.9:5060", refusePeer},
		{"in-dialog BYE from peer", sip.BYE, true, ourRoute, "198.51.100.7:5060", relayDialog},
		{"in-dialog BYE from pool member", sip.BYE, true, ourRoute, "10.0.0.12:5060", relayDialog},
		{"in-dialog BYE from LAN socket", sip.BYE, true, ourRoute, "10.0.0.5:5061", relayDialog},
		{"in-dialog BYE with no Route of ours", sip.BYE, true, "", "198.51.100.7:5060", noDialog},
		{"in-dialog re-INVITE with only a foreign Route", sip.INVITE, true, foreignRoute, "198.51.100.7:5060", noDialog},
		{"out-of-dialog MESSAGE with our Route", sip.MESSAGE, false, ourRoute, "198.51.100.7:5060", notAllowed},
		{"out-of-dialog MESSAGE with preloaded Route", sip.MESSAGE, false, ourRoute, "192.0.2.9:5060", notAllowed},
		{"out-of-dialog OPTIONS from stranger", sip.OPTIONS, false, foreignRoute, "192.0.2.9:5060", notAllowed},
		{"out-of-dialog ACK with our Route", sip.ACK, false, ourRoute, "198.51.100.7:5060", notAllowed},
		{"in-dialog BYE with unparseable source", sip.BYE, true, ourRoute, "not-an-address", refusePeer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := dialogTestProxy()
			req := dialogTestRequest(t, tc.method, tc.toTag, tc.route, tc.source)
			popped := p.popRoutes(req)
			before := req.Destination()
			if got := p.dialogRoute(req, popped); got != tc.want {
				t.Fatalf("decision = %v, want %v (relayed=%v)", got, tc.want, got == relayDialog)
			}
			// The decision alone must never set a destination: relay() is the
			// only path that sends a request out.
			if req.Destination() != before {
				t.Errorf("decision changed destination from %q to %q", before, req.Destination())
			}
		})
	}
}

func TestLANForOnlyKnowsConfiguredAddresses(t *testing.T) {
	rt := dialogTestProxy().rt.Load()
	for _, addr := range []string{"10.0.0.12", "10.0.0.5"} {
		if !rt.LANFor(netip.MustParseAddr(addr)) {
			t.Errorf("LANFor(%s) = false, want true", addr)
		}
	}
	for _, addr := range []string{"192.0.2.9", "10.0.0.99", "203.0.113.5"} {
		if rt.LANFor(netip.MustParseAddr(addr)) {
			t.Errorf("LANFor(%s) = true, want false", addr)
		}
	}
}

// dialogTestRequestRoutes builds an in-dialog request with a chosen Request-URI
// and one Route header per entry, so a test can put our own Route first and a
// second hop after it.
func dialogTestRequestRoutes(t *testing.T, method sip.RequestMethod, ruri, source string, routes ...string) *sip.Request {
	t.Helper()
	raw := fmt.Sprintf("%s %s SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bK-dest-%s\r\n"+
		"From: <sip:caller@198.51.100.7>;tag=from-tag\r\n"+
		"To: <sip:1000@10.0.0.12>;tag=forged\r\n"+
		"Call-ID: dialog-dest-test\r\n"+
		"CSeq: 1 %s\r\n"+
		"Max-Forwards: 69\r\n", method, ruri, method, method)
	for _, r := range routes {
		raw += "Route: " + r + "\r\n"
	}
	raw += "Content-Length: 0\r\n\r\n"
	msg, err := sip.ParseMessage([]byte(raw))
	if err != nil {
		t.Fatalf("parse %s: %v", method, err)
	}
	req := msg.(*sip.Request)
	req.SetSource(source)
	return req
}

// #42: an in-dialog request is relayed only when its next hop is a pool member
// or a peer. A forged request from a peer that names some other host, through
// our Route or a second Route, is refused before anything is sent.
func TestDialogRouteChecksDestination(t *testing.T) {
	ourRoute := "<sip:203.0.113.5:5060;lr>"
	carrierRoute := "<sip:198.51.100.9:5060;lr>"
	cases := []struct {
		name   string
		method sip.RequestMethod
		ruri   string
		source string
		routes []string
		want   routeOutcome
	}{
		{"forged in-dialog INVITE from peer to a non-member", sip.INVITE,
			"sip:9999@10.0.0.99:5060", "198.51.100.7:5060", []string{ourRoute}, refuseDest},
		{"forged in-dialog INVITE from peer, next Route is a non-member", sip.INVITE,
			"sip:1000@10.0.0.12", "198.51.100.7:5060", []string{ourRoute, "<sip:10.0.0.99:5060;lr>"}, refuseDest},
		{"in-dialog INVITE from peer to a hostname that is not a member", sip.INVITE,
			"sip:9999@internal.example:5060", "198.51.100.7:5060", []string{ourRoute}, refuseDest},
		{"in-dialog BYE from peer to a non-member", sip.BYE,
			"sip:1000@10.0.0.99", "198.51.100.7:5060", []string{ourRoute}, refuseDest},
		{"in-dialog ACK from peer to a non-member", sip.ACK,
			"sip:1000@10.0.0.99", "198.51.100.7:5060", []string{ourRoute}, refuseDest},
		{"in-dialog BYE from peer to a pool member", sip.BYE,
			"sip:1000@10.0.0.12", "198.51.100.7:5060", []string{ourRoute}, relayDialog},
		{"in-dialog BYE from pool member to the carrier", sip.BYE,
			"sip:1000@10.0.0.12", "10.0.0.12:5060", []string{ourRoute, carrierRoute}, relayDialog},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := dialogTestProxy()
			req := dialogTestRequestRoutes(t, tc.method, tc.ruri, tc.source, tc.routes...)
			popped := p.popRoutes(req)
			if got := p.dialogRoute(req, popped); got != tc.want {
				t.Fatalf("decision = %v, want %v", got, tc.want)
			}
		})
	}
}

// A cloned request shares sipgo's Max-Forwards header pointer: headerClone
// returns the same header. Decrementing it in place lowered the caller's own
// request, so each failover attempt started one hop shorter (69, then 68).
func TestDecMaxForwardsLeavesTheClonedSourceAlone(t *testing.T) {
	req := dialogTestRequest(t, sip.INVITE, false, "", "198.51.100.7:5060")
	out := req.Clone()
	decMaxForwards(out)
	if got := out.MaxForwards().Val(); got != 68 {
		t.Errorf("forwarded Max-Forwards = %d, want 68", got)
	}
	if got := req.MaxForwards().Val(); got != 69 {
		t.Errorf("source Max-Forwards = %d, want 69 (it was changed in place)", got)
	}
}
