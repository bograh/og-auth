// Package geo gives sessions an approximate location (SES-1) from a local
// MaxMind GeoLite2 or GeoIP2 City database. Lookups never leave the server
// (§9.5.2). The database is not bundled: its licence requires operators to
// download it themselves.
package geo

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Location is what a session records: a city, when known, and a country.
type Location struct {
	City    string `json:"city,omitempty"`
	Country string `json:"country,omitempty"`
}

// String is the form shown to users, e.g. "Accra, GH".
func (l Location) String() string {
	switch {
	case l.City != "" && l.Country != "":
		return l.City + ", " + l.Country
	case l.Country != "":
		return l.Country
	default:
		return l.City
	}
}

// Locator looks up IP addresses.
type Locator struct {
	db *maxminddb.Reader
}

// Open loads a City database (.mmdb).
func Open(path string) (*Locator, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geo: open %s: %w", path, err)
	}
	return &Locator{db: db}, nil
}

// Close releases the database.
func (l *Locator) Close() error {
	if l == nil {
		return nil
	}
	return l.db.Close()
}

type cityRecord struct {
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// Lookup returns the location as stored JSON, or nil when the address is
// unknown, private, or there is no database. A nil Locator looks up nothing.
func (l *Locator) Lookup(ip netip.Addr) []byte {
	if l == nil || !ip.IsValid() || ip.IsPrivate() || ip.IsLoopback() {
		return nil
	}
	var rec cityRecord
	if err := l.db.Lookup(ip.Unmap()).Decode(&rec); err != nil {
		return nil
	}
	loc := Location{City: rec.City.Names["en"], Country: rec.Country.ISOCode}
	if loc == (Location{}) {
		return nil
	}
	raw, _ := json.Marshal(loc)
	return raw
}

// Describe turns stored JSON back into the display form, or "".
func Describe(raw []byte) string {
	var loc Location
	if len(raw) == 0 || json.Unmarshal(raw, &loc) != nil {
		return ""
	}
	return loc.String()
}
