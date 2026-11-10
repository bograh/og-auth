package httpapi

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIP(t *testing.T) {
	s := &Server{trustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}}
	cases := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"direct client", "203.0.113.7:4444", nil, "203.0.113.7"},
		// An untrusted peer cannot pick its own address to dodge rate limits.
		{"spoofed header from untrusted peer", "203.0.113.7:4444", []string{"1.2.3.4"}, "203.0.113.7"},
		{"behind one trusted proxy", "10.0.0.5:80", []string{"198.51.100.9"}, "198.51.100.9"},
		// The client controls the left of the list; only the right is trustworthy.
		{"client-supplied prefix is ignored", "10.0.0.5:80", []string{"1.2.3.4, 198.51.100.9"}, "198.51.100.9"},
		{"chain of trusted proxies", "10.0.0.5:80", []string{"198.51.100.9, 10.0.0.9, 10.0.0.8"}, "198.51.100.9"},
		{"multiple header lines", "10.0.0.5:80", []string{"1.2.3.4", "198.51.100.9, 10.0.0.9"}, "198.51.100.9"},
		{"all hops trusted", "10.0.0.5:80", []string{"10.0.0.9"}, "10.0.0.5"},
		{"garbage header", "10.0.0.5:80", []string{"not-an-ip"}, "10.0.0.5"},
		{"ipv4-mapped ipv6 peer", "[::ffff:203.0.113.7]:4444", nil, "203.0.113.7"},
		{"ipv6 loopback proxy", "[::1]:80", []string{"2001:db8::1"}, "2001:db8::1"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := s.clientIP(r).String(); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestBearer(t *testing.T) {
	for header, want := range map[string]string{
		"Bearer abc": "abc", "bearer abc": "abc", "Bearer  abc ": "abc",
		"": "", "abc": "", "Basic abc": "", "Bearer": "",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", header)
		if got := bearer(r); got != want {
			t.Errorf("%q: got %q, want %q", header, got, want)
		}
	}
}
