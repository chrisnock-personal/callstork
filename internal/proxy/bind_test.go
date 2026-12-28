package proxy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/emiago/sipgo"
)

// Run binds each SIP socket before it starts registration. bind is the step
// Run calls for each socket, so when it returns the port must already be taken.
func TestBindHoldsPortBeforeReturning(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			addr := freeAddr(t, transport)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ua, err := sipgo.NewUA()
			if err != nil {
				t.Fatal(err)
			}
			defer ua.Close()
			srv, err := sipgo.NewServer(ua)
			if err != nil {
				t.Fatal(err)
			}
			p := &Proxy{srv: srv}
			serve, err := p.bind(ctx, Socket{Listen: addr, Transport: transport})
			if err != nil {
				t.Fatalf("bind %s %s: %v", transport, addr, err)
			}
			// A second socket on the same port must fail: the port is already ours.
			if transport == "udp" {
				if c, err := net.ListenPacket("udp", addr); err == nil {
					c.Close()
					t.Fatal("udp port was free after bind returned")
				}
			} else {
				if l, err := net.Listen("tcp", addr); err == nil {
					l.Close()
					t.Fatal("tcp port was free after bind returned")
				}
			}
			done := make(chan error, 1)
			go func() { done <- serve() }()
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("serve did not return after the context was cancelled")
			}
		})
	}
}

// freeAddr returns a loopback address whose port was free a moment ago.
func freeAddr(t *testing.T, transport string) string {
	t.Helper()
	if transport == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}
