package sms

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTwilio(t *testing.T) {
	var got struct{ path, to, from, body, user, pass string }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got.path, got.to, got.from, got.body = r.URL.Path, r.PostForm.Get("To"), r.PostForm.Get("From"), r.PostForm.Get("Body")
		got.user, got.pass, _ = r.BasicAuth()
		w.WriteHeader(201)
	}))
	defer srv.Close()
	tw := Twilio{AccountSID: "AC123", AuthToken: "tok", From: "+15550000000", BaseURL: srv.URL}
	if err := tw.Send(context.Background(), "+233241234567", "Your code is 123456"); err != nil {
		t.Fatal(err)
	}
	if got.path != "/2010-04-01/Accounts/AC123/Messages.json" || got.to != "+233241234567" || got.from != "+15550000000" ||
		got.body != "Your code is 123456" || got.user != "AC123" || got.pass != "tok" {
		t.Fatalf("request: %+v", got)
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) }))
	defer failing.Close()
	tw.BaseURL = failing.URL
	err := tw.Send(context.Background(), "+233241234567", "Your code is 654321")
	if err == nil || strings.Contains(err.Error(), "654321") || strings.Contains(err.Error(), "tok") {
		t.Fatalf("error must not leak the code or token: %v", err)
	}
}

func TestE164(t *testing.T) {
	for _, ok := range []string{"+233241234567", "+14155550100"} {
		if !E164.MatchString(ok) {
			t.Errorf("%s should be valid", ok)
		}
	}
	for _, bad := range []string{"0241234567", "+0123456789", "+1", "+1415555010012345", "+1 415 555 0100"} {
		if E164.MatchString(bad) {
			t.Errorf("%s should be invalid", bad)
		}
	}
}

func TestVonage(t *testing.T) {
	var form url.Values
	status := "0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		_, _ = w.Write([]byte(`{"message-count":"1","messages":[{"status":"` + status + `"}]}`))
	}))
	defer srv.Close()
	v := Vonage{APIKey: "k", APISecret: "s3cret", From: "Acme", BaseURL: srv.URL}
	if err := v.Send(context.Background(), "+233241234567", "123456 is your code"); err != nil {
		t.Fatal(err)
	}
	if form.Get("to") != "233241234567" || form.Get("from") != "Acme" || form.Get("api_secret") != "s3cret" || form.Get("text") != "123456 is your code" {
		t.Fatalf("form: %v", form)
	}
	status = "4" // invalid credentials, still HTTP 200
	err := v.Send(context.Background(), "+233241234567", "123456 is your code")
	if err == nil || strings.Contains(err.Error(), "123456") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("refused message: %v", err)
	}
}

func TestMessageBird(t *testing.T) {
	var auth string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	m := MessageBird{AccessKey: "live_x", From: "+15550100000", BaseURL: srv.URL}
	if err := m.Send(context.Background(), "+447700900123", "hi"); err != nil {
		t.Fatal(err)
	}
	if auth != "AccessKey live_x" || body["recipients"].([]any)[0] != "447700900123" || body["originator"] != "15550100000" {
		t.Fatalf("request: %s %v", auth, body)
	}
}

func TestAllowed(t *testing.T) {
	if !Allowed("+233241234567", nil) || !Allowed("+233241234567", []string{"+44", "+233"}) || Allowed("+15550100000", []string{"+44", "+233"}) {
		t.Fatal("allowlist")
	}
}
