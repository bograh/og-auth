package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSign(t *testing.T) {
	ts := time.Unix(1_800_000_000, 0)
	got := Sign([]byte("whsec_test"), ts, []byte(`{"a":1}`))
	mac := hmac.New(sha256.New, []byte("whsec_test"))
	mac.Write([]byte(`1800000000.{"a":1}`))
	if want := "t=1800000000,v1=" + hex.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("Sign = %s, want %s", got, want)
	}
	if Sign([]byte("other"), ts, []byte(`{"a":1}`)) == got || Sign([]byte("whsec_test"), ts.Add(time.Second), []byte(`{"a":1}`)) == got {
		t.Fatal("signature does not depend on secret and timestamp")
	}
}

func TestBlockedAddresses(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true,
		"169.254.169.254": true, "100.64.0.1": true, "0.0.0.0": true, "::": true, "fd00::1": true, "fe80::1": true,
		"::ffff:127.0.0.1": true, "::ffff:169.254.169.254": true, "64:ff9b::a9fe:a9fe": true, "224.0.0.1": true,
		"8.8.8.8": false, "1.1.1.1": false, "2606:4700:4700::1111": false,
	} {
		if got := blocked(netip.MustParseAddr(addr)); got != want {
			t.Errorf("blocked(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestDeliverRefusesInternalAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	// httptest listens on 127.0.0.1: exactly what a hostile endpoint would point at.
	_, err := Deliver(context.Background(), NewClient(false, time.Second), srv.URL, "id", []byte("s"), []byte("{}"), time.Now())
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("delivery to loopback: %v", err)
	}
	// A hostname that resolves to loopback is caught too (checked after DNS).
	host := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	if _, err := Deliver(context.Background(), NewClient(false, time.Second), host, "id", []byte("s"), []byte("{}"), time.Now()); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("delivery to localhost: %v", err)
	}
}

func TestDeliverSendsSignedRequestAndDoesNotFollowRedirects(t *testing.T) {
	var gotBody []byte
	var gotHeaders http.Header
	redirected := false
	mux := http.NewServeMux()
	mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHeaders = r.Header
		w.WriteHeader(204)
	})
	mux.HandleFunc("/bounce", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/latest/", func(http.ResponseWriter, *http.Request) { redirected = true })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := NewClient(true, time.Second) // allow loopback for the test server
	now := time.Now()

	status, err := Deliver(context.Background(), client, srv.URL+"/hook", "evt_1", []byte("secret"), []byte(`{"type":"user.created"}`), now)
	if err != nil || status != 204 {
		t.Fatalf("deliver: %d %v", status, err)
	}
	if string(gotBody) != `{"type":"user.created"}` || gotHeaders.Get(HeaderID) != "evt_1" ||
		gotHeaders.Get(HeaderSignature) != Sign([]byte("secret"), now, gotBody) || gotHeaders.Get("Content-Type") != "application/json" {
		t.Fatalf("request: body=%s headers=%v", gotBody, gotHeaders)
	}
	if status, err := Deliver(context.Background(), client, srv.URL+"/bounce", "evt_2", []byte("s"), []byte("{}"), now); err != nil || status != http.StatusFound || redirected {
		t.Fatalf("redirect followed: status=%d err=%v redirected=%v", status, err, redirected)
	}
}
