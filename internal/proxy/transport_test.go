package proxy

import (
	"net"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
)

func TestListenTransportsCompile(t *testing.T) {
	y := strings.Replace(strings.Replace(lab, "%LAN%", "6060", 1), "port: 6060 }", "port: 6060, transport: tcp }", 1)
	rt := compile(t, y)
	if rt.Peer.Transport != "tcp" || rt.LAN.Transport != "udp" {
		t.Fatalf("transports = %q/%q, want tcp/udp", rt.Peer.Transport, rt.LAN.Transport)
	}
	if !rt.DoubleRR {
		t.Error("a peer TCP socket and a LAN UDP socket need the RFC 5658 pair")
	}

	y = strings.Replace(y, "sip:192.0.2.10", "sips:192.0.2.10", 1)
	y = strings.Replace(y, "sip:192.0.2.11:5080", "sip:192.0.2.11:5080;transport=tcp", 1)
	rt = compile(t, y)
	members := rt.Pools["dids"].Members
	if members[0].Transport != "tls" || members[1].Transport != "tcp" {
		t.Fatalf("member transports = %q/%q, want tls/tcp", members[0].Transport, members[1].Transport)
	}
}

func TestRecordRouteCarriesTransport(t *testing.T) {
	y := strings.Replace(strings.Replace(lab, "%LAN%", "6060", 1), "port: 6060 }", "port: 6060, transport: tcp }", 1)
	rt := compile(t, y)
	req := sip.NewRequest(sip.INVITE, sip.Uri{User: "447700900123", Host: "127.0.0.1"})
	c := &call{p: &Proxy{rrKey: []byte("transport-test-key")}, rt: rt, req: req, rule: &rt.Rules[0]}
	m := &Member{URI: sip.Uri{Host: "192.0.2.10", Port: 5060}, Transport: "tcp"}
	out := c.build(m, sip.Uri{Scheme: "sip", User: "1000", Host: "192.0.2.10", Port: 5060})
	if out.Transport() != "tcp" {
		t.Errorf("outbound transport = %q, want tcp", out.Transport())
	}
	rrs := out.GetHeaders("Record-Route")
	if len(rrs) != 2 {
		t.Fatalf("got %d Record-Route headers, want 2", len(rrs))
	}
	for i, want := range []string{"udp", "tcp"} {
		rr, ok := rrs[i].(*sip.RecordRouteHeader)
		if !ok {
			t.Fatalf("Record-Route %d is %T", i, rrs[i])
		}
		got, _ := rr.Address.UriParams.Get("transport")
		if got != want {
			t.Errorf("Record-Route %d transport = %q, want %q", i, got, want)
		}
	}
}

func TestTLSConfigRejectsDifferentCertificates(t *testing.T) {
	rt := &Runtime{
		Peer: Socket{Transport: "tls", CertFile: "a.pem", KeyFile: "a.key"},
		LAN:  Socket{Transport: "tls", CertFile: "b.pem", KeyFile: "b.key"},
	}
	_, err := tlsConfig(rt)
	if err == nil || !strings.Contains(err.Error(), "same cert_file") {
		t.Errorf("want a different-certificate error, got %v", err)
	}
}

type fakeWriteConn struct {
	written []byte
}

func (c *fakeWriteConn) LocalAddr() net.Addr        { return &net.TCPAddr{} }
func (c *fakeWriteConn) WriteMsg(sip.Message) error { return nil }
func (c *fakeWriteConn) Ref(int) int                { return 1 }
func (c *fakeWriteConn) TryClose() (int, error)     { return 1, nil }
func (c *fakeWriteConn) Close() error               { return nil }
func (c *fakeWriteConn) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	return len(b), nil
}

func TestWriteKeepAlive(t *testing.T) {
	conn := &fakeWriteConn{}
	if err := writeKeepAlive(conn); err != nil {
		t.Fatal(err)
	}
	if string(conn.written) != "\r\n\r\n" {
		t.Errorf("keep-alive = %q, want a double CRLF", conn.written)
	}
}

func TestStripViaIPv6Destination(t *testing.T) {
	req := sip.NewRequest(sip.INVITE, sip.Uri{User: "1000", Host: "::1"})
	req.AppendHeader(&sip.ViaHeader{
		ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP",
		Host: "[::1]", Port: 6060,
		Params: sip.HeaderParams{{K: "branch", V: "z9hG4bKleaf"}, {K: "rport", V: ""}},
	})
	req.AppendHeader(&sip.ViaHeader{
		ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP",
		Host: "[::1]", Port: 5060,
		Params: sip.HeaderParams{{K: "branch", V: "z9hG4bKtest"}, {K: "rport", V: ""}},
	})
	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	// The next Via carries the caller's RFC 3581 address, with an unbracketed
	// IPv6 literal in received=, as an upstream proxy would send it.
	vias := res.GetHeaders("Via")
	via := vias[1].(*sip.ViaHeader)
	via.Params.Add("received", "::1")
	via.Params.Add("rport", "37352")
	out := stripVia(res)
	if got, want := out.Destination(), "[::1]:37352"; got != want {
		t.Errorf("destination = %q, want %q", got, want)
	}
	if v := out.Via(); v == nil || v.Host != "[::1]" {
		t.Errorf("top Via after strip = %v, want the caller's [::1] hop", v)
	}
}
