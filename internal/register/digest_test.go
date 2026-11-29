package register

import (
	"strings"
	"testing"
)

func TestParseChallenge(t *testing.T) {
	c, err := parseChallenge(`Digest realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth, auth-int", opaque="a,b=c", stale=TRUE, algorithm=SHA-256`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Realm != "testrealm@host.com" || c.Nonce != "dcd98b7102dd2f0e8b11d0f600bfb0c093" {
		t.Fatalf("realm/nonce: %+v", c)
	}
	if c.QOP != "auth" || c.Algorithm != "SHA-256" || c.Opaque != "a,b=c" || !c.Stale {
		t.Fatalf("parsed: %+v", c)
	}
	c, err = parseChallenge(`Digest realm="a,b", nonce="n"`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Algorithm != "MD5" || c.QOP != "" || c.Realm != "a,b" {
		t.Fatalf("defaults: %+v", c)
	}
	for _, bad := range []string{
		`Basic realm="x"`,
		`Digest realm="x"`,
		`Digest realm="x", nonce="n", algorithm=SHA-512`,
		`Digest realm="x", nonce="n", qop="auth-int"`,
	} {
		if _, err := parseChallenge(bad); err == nil {
			t.Errorf("accepted bad challenge %q", bad)
		}
	}
}

func TestAuthorizationVectors(t *testing.T) {
	const (
		user    = "Mufasa"
		pass    = "Circle Of Life"
		realm   = "testrealm@host.com"
		nonce   = "dcd98b7102dd2f0e8b11d0f600bfb0c093"
		cnonce  = "0a4f113b"
		nc      = "00000001"
		uri     = "sip:1000@atlanta.com"
		method  = "REGISTER"
		md5Auth = "82840d8f61073f55609d8bf9b526222a"
	)
	cases := []struct {
		name, algorithm, qop, want string
	}{
		{"md5-auth", "MD5", "auth", md5Auth},
		{"md5-no-qop", "MD5", "", "93e0a9d25b58d864dfe85340834e1dbb"},
		{"md5-sess", "MD5-sess", "auth", "27acd41d5fc11ce0fcb8aa305e0cbc6f"},
		{"sha256-auth", "SHA-256", "auth", "cacdabefc6ddd223868777cbb216871bfad7e45e5348505e5ca78aedac03a51d"},
		{"sha256-sess", "SHA-256-sess", "auth", "b91f049db442afa2ecdacff31c53e79d5ed6443fa388b8db1723bbfa13b03839"},
		{"sha256-no-qop", "SHA-256", "", "11a5ceed2b7b074b5af2bc3853451ac2c0994499f6225ac1e2812c2cf2fb5f01"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Challenge{Realm: realm, Nonce: nonce, Algorithm: tc.algorithm, QOP: tc.qop, Opaque: "a,b"}
			got := Authorization(c, user, pass, method, uri, cnonce, nc)
			if !strings.Contains(got, `response="`+tc.want+`"`) {
				t.Errorf("wrong response in %q (want %s)", got, tc.want)
			}
			if !strings.Contains(got, `username="Mufasa"`) ||
				!strings.Contains(got, `uri="sip:1000@atlanta.com"`) ||
				!strings.Contains(got, `opaque="a,b"`) {
				t.Errorf("missing params in %q", got)
			}
			if tc.qop == "" && (strings.Contains(got, "qop=") || strings.Contains(got, "nc=")) {
				t.Errorf("legacy digest should not send qop/nc: %q", got)
			}
		})
	}
}

func TestAuthorizationEscape(t *testing.T) {
	c := Challenge{Realm: `a"b`, Nonce: "n", Algorithm: "MD5", QOP: "auth"}
	got := Authorization(c, `u\s`, "p", "REGISTER", "sip:x@y", "c", "00000001")
	if !strings.Contains(got, `username="u\\s"`) || !strings.Contains(got, `realm="a\"b"`) {
		t.Errorf("escaping: %q", got)
	}
}
