package main

import "testing"

func TestLoopbackAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8080":    true,
		"[::1]:8080":        true,
		"localhost:8080":    true,
		":8080":             false,
		"0.0.0.0:8080":      false,
		"192.168.1.10:8080": false,
		"example.com:8080":  false,
		"nonsense":          false,
	}
	for addr, want := range cases {
		if got := loopbackAddr(addr); got != want {
			t.Errorf("loopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
