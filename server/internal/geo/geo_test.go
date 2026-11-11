package geo_test

import (
	"net/netip"
	"testing"

	"github.com/og-auth/og-auth/server/internal/geo"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

func TestLookup(t *testing.T) {
	path := testutil.GeoDB(t, map[string][2]string{
		"203.0.113.0/24":  {"Accra", "GH"},
		"198.51.100.0/24": {"", "NG"},
	})
	l, err := geo.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for ip, want := range map[string]string{
		"203.0.113.9":        "Accra, GH",
		"::ffff:203.0.113.9": "Accra, GH",
		"198.51.100.1":       "NG",
		"192.0.2.1":          "", // not in the database
		"10.0.0.1":           "", // private
		"127.0.0.1":          "",
	} {
		if got := geo.Describe(l.Lookup(netip.MustParseAddr(ip))); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	var none *geo.Locator
	if none.Lookup(netip.MustParseAddr("203.0.113.9")) != nil {
		t.Error("a nil locator found something")
	}
	if _, err := geo.Open("/nonexistent.mmdb"); err == nil {
		t.Error("opened a missing file")
	}
}
