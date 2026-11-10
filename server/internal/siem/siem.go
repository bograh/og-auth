// Package siem delivers batches of audit events to a SIEM (AUD-4): JSON
// lines POSTed over HTTP, or gzipped JSON-lines objects in S3-compatible
// storage. Both go through the SSRF-safe transport webhooks use.
package siem

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/og-auth/og-auth/server/internal/webhook"
)

// HTTPConfig is an HTTP sink.
type HTTPConfig struct {
	URL string `json:"url"`
}

// S3Config is an S3-compatible sink. The secret key is stored separately.
type S3Config struct {
	Endpoint    string `json:"endpoint"` // e.g. https://s3.eu-west-1.amazonaws.com
	Region      string `json:"region"`
	Bucket      string `json:"bucket"`
	Prefix      string `json:"prefix"`
	AccessKeyID string `json:"access_key_id"`
}

// Lines encodes events as JSON lines.
func Lines(events []any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf) // one object per line, newline-terminated
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// SendHTTP POSTs body as application/x-ndjson, signed like a webhook.
func SendHTTP(ctx context.Context, client *http.Client, cfg HTTPConfig, secret []byte, batchID string, body []byte, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("siem: invalid URL")
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "Og-Auth-Audit-Stream/1")
	req.Header.Set(webhook.HeaderID, batchID)
	req.Header.Set(webhook.HeaderSignature, webhook.Sign(secret, now, body))
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, webhook.ErrBlockedAddress) {
			return webhook.ErrBlockedAddress
		}
		return errors.New("siem: could not reach the endpoint")
	}
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("siem: endpoint answered %d", res.StatusCode)
	}
	return nil
}

// ObjectKey names a batch's object: <prefix>/YYYY/MM/DD/<first event>-<batch>.jsonl.gz.
func ObjectKey(prefix string, first time.Time, batchID string) string {
	p := strings.Trim(prefix, "/")
	if p != "" {
		p += "/"
	}
	return fmt.Sprintf("%s%s/%s-%s.jsonl.gz", p, first.UTC().Format("2006/01/02"), first.UTC().Format("20060102T150405.000000Z"), batchID)
}

// SendS3 uploads body, gzipped, to the bucket.
func SendS3(ctx context.Context, transport http.RoundTripper, cfg S3Config, secretKey string, key string, body []byte) error {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("siem: invalid S3 endpoint")
	}
	client, err := minio.New(u.Host, &minio.Options{
		Creds:     credentials.NewStaticV4(cfg.AccessKeyID, secretKey, ""),
		Secure:    u.Scheme == "https",
		Region:    cfg.Region,
		Transport: transport,
	})
	if err != nil {
		return errors.New("siem: S3 client: " + err.Error())
	}
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_, err = client.PutObject(ctx, cfg.Bucket, key, bytes.NewReader(gz.Bytes()), int64(gz.Len()), minio.PutObjectOptions{
		ContentType: "application/x-ndjson", ContentEncoding: "gzip",
	})
	if err != nil {
		var er minio.ErrorResponse
		if errors.As(err, &er) {
			return fmt.Errorf("siem: S3 answered %s", er.Code) // no request details: they may carry credentials
		}
		if errors.Is(err, webhook.ErrBlockedAddress) {
			return webhook.ErrBlockedAddress
		}
		return errors.New("siem: could not reach S3")
	}
	return nil
}
