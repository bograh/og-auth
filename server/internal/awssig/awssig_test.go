package awssig

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7/pkg/signer"
)

const (
	akid   = "AKIDEXAMPLE"
	secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
)

// The worked example from the AWS SigV4 documentation.
func TestDocumentedExample(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if err := Sign(req, Credentials{AccessKeyID: akid, SecretAccessKey: secret}, "us-east-1", "iam", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	want := "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, "SignedHeaders=content-type;host;x-amz-date, Signature="+want) {
		t.Fatalf("authorization: %s", got)
	}
}

// Same inputs as minio-go's (independent) S3 signer must give the same
// signature.
func TestMatchesMinioSigner(t *testing.T) {
	now := time.Now().UTC()
	body := `{"FromEmailAddress":"a@example.com"}`
	mk := func() *http.Request {
		req, _ := http.NewRequest(http.MethodPost, "https://bucket.s3.eu-west-1.amazonaws.com/a%20b/key?uploads=&x-id=Put%20Object", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Amz-Content-Sha256", hexSHA([]byte(body)))
		req.Header.Set("X-Amz-Date", now.Format("20060102T150405Z"))
		return req
	}
	ours := mk()
	if err := Sign(ours, Credentials{AccessKeyID: akid, SecretAccessKey: secret, SessionToken: "tok"}, "eu-west-1", "s3", now); err != nil {
		t.Fatal(err)
	}
	theirs := signer.SignV4(*mk(), akid, secret, "tok", "eu-west-1")
	sig := func(h string) string { _, after, _ := strings.Cut(h, "Signature="); return after }
	if sig(ours.Header.Get("Authorization")) != sig(theirs.Header.Get("Authorization")) {
		t.Fatalf("ours:   %s\ntheirs: %s", ours.Header.Get("Authorization"), theirs.Header.Get("Authorization"))
	}
}
