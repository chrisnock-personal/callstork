// Package register implements REGISTER client bindings for SIP peers,
// including RFC 3261 and RFC 8760 digest authentication.
package register

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"sort"
	"strings"
)

// Challenge is the parsed part of a WWW-Authenticate / Proxy-Authenticate
// Digest header that the client needs to compute a response.
type Challenge struct {
	Realm     string
	Nonce     string
	Opaque    string
	Algorithm string // MD5, MD5-sess, SHA-256 or SHA-256-sess
	QOP       string // auth, or empty for RFC 2069-style digest
	Stale     bool
}

// parseChallenge reads a Digest challenge. Values may be quoted and may
// contain commas, so a plain strings.Split on "," is not sufficient.
func parseChallenge(value string) (Challenge, error) {
	value = strings.TrimSpace(value)
	if len(value) < 6 || !strings.EqualFold(value[:6], "Digest") {
		return Challenge{}, fmt.Errorf("not a Digest challenge: %q", value)
	}
	params, err := splitParams(value[6:])
	if err != nil {
		return Challenge{}, err
	}
	c := Challenge{Algorithm: strings.TrimSpace(params["algorithm"])}
	if c.Algorithm == "" {
		c.Algorithm = "MD5"
	}
	c.Realm = params["realm"]
	c.Nonce = params["nonce"]
	c.Opaque = params["opaque"]
	if v, ok := params["stale"]; ok && strings.EqualFold(v, "true") {
		c.Stale = true
	}
	if qop := params["qop"]; qop != "" {
		found := map[string]bool{}
		for _, q := range strings.Split(qop, ",") {
			found[strings.ToLower(strings.TrimSpace(strings.Trim(q, `"`)))] = true
		}
		switch {
		case found["auth"]:
			c.QOP = "auth"
		case found["auth-int"]:
			return Challenge{}, fmt.Errorf("digest qop auth-int is not supported")
		}
	}
	if c.Realm == "" || c.Nonce == "" {
		return Challenge{}, fmt.Errorf("digest challenge has no realm or nonce")
	}
	switch strings.ToLower(c.Algorithm) {
	case "md5":
		c.Algorithm = "MD5"
	case "md5-sess":
		c.Algorithm = "MD5-sess"
	case "sha-256":
		c.Algorithm = "SHA-256"
	case "sha-256-sess":
		c.Algorithm = "SHA-256-sess"
	default:
		return Challenge{}, fmt.Errorf("unsupported digest algorithm %q", params["algorithm"])
	}
	return c, nil
}

// splitParams parses the comma-separated name=value pairs of a digest header,
// keeping quoted commas inside their value.
func splitParams(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range splitOutsideQuotes(s) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("digest parameter %q has no value", part)
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) && len(value) >= 2 {
			value = value[1 : len(value)-1]
		}
		out[strings.ToLower(strings.TrimSpace(name))] = value
	}
	return out, nil
}

func splitOutsideQuotes(s string) []string {
	var parts []string
	start, quoted, escaped := 0, false, false
	for i, r := range s {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && quoted:
			escaped = true
		case r == '"':
			quoted = !quoted
		case r == ',' && !quoted:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

func digestHash(algorithm string) hash.Hash {
	if strings.HasSuffix(strings.ToLower(algorithm), "-sess") {
		algorithm = strings.TrimSuffix(algorithm, "-sess")
	}
	if strings.EqualFold(algorithm, "SHA-256") {
		return sha256.New()
	}
	return md5.New()
}

func hexHash(h hash.Hash, parts ...string) string {
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Authorization computes a Digest Authorization (or Proxy-Authorization)
// header value. nc starts at 00000001 for each new challenge; a retry with the
// same nonce would increment it.
func Authorization(c Challenge, username, password, method, uri, cnonce, nc string) string {
	algorithm := c.Algorithm
	sess := strings.HasSuffix(strings.ToLower(algorithm), "-sess")
	ha1 := hexHash(digestHash(algorithm), username+":"+c.Realm+":"+password)
	if sess {
		ha1 = hexHash(digestHash(algorithm), ha1+":"+c.Nonce+":"+cnonce)
	}
	ha2 := hexHash(digestHash(algorithm), method+":"+uri)
	var response string
	if c.QOP == "auth" {
		response = hexHash(digestHash(algorithm), ha1+":"+c.Nonce+":"+nc+":"+cnonce+":"+c.QOP+":"+ha2)
	} else {
		response = hexHash(digestHash(algorithm), ha1+":"+c.Nonce+":"+ha2)
	}

	params := []string{
		`username="` + escapeQuoted(username) + `"`,
		`realm="` + escapeQuoted(c.Realm) + `"`,
		`nonce="` + escapeQuoted(c.Nonce) + `"`,
		`uri="` + escapeQuoted(uri) + `"`,
		`response="` + response + `"`,
		"algorithm=" + algorithm,
	}
	if c.QOP != "" {
		params = append(params, "qop="+c.QOP, "nc="+nc, `cnonce="`+cnonce+`"`)
	}
	if c.Opaque != "" {
		params = append(params, `opaque="`+escapeQuoted(c.Opaque)+`"`)
	}
	sort.Slice(params, func(i, j int) bool { return params[i] < params[j] })
	return "Digest " + strings.Join(params, ", ")
}

func escapeQuoted(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// newCnonce returns a random client nonce for a digest challenge.
func newCnonce() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
