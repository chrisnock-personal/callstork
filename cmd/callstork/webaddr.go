package main

import (
	"net"
	"strings"
)

// loopbackAddr reports whether a listen address accepts connections only from
// this machine. An empty host (all interfaces) is not loopback.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
