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
	creds := credentials.NewStaticV4(cfg.AccessKeyID, secretKey, "")
	if cfg.AccessKeyID == "" {
		// The server's own AWS credentials: environment, web identity
		// (EKS pod roles), ECS task role or EC2 instance role.
		creds = credentials.NewChainCredentials([]credentials.Provider{&credentials.EnvAWS{}, &credentials.IAM{}})
	}
	client, err := minio.New(u.Host, &minio.Options{
		Creds:     creds,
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

// SplunkConfig is a Splunk HTTP Event Collector sink. The HEC token is
// stored separately, sealed.
type SplunkConfig struct {
	// URL is the HEC base, e.g. https://splunk.example.com:8088.
	URL string `json:"url"`
	// Index optionally routes the events.
	Index string `json:"index,omitempty"`
}

// DatadogConfig is a Datadog Logs sink. The API key is stored separately.
type DatadogConfig struct {
	// Site is the Datadog site, e.g. datadoghq.com or datadoghq.eu.
	Site string `json:"site"`
	// URL overrides the intake URL (tests, proxies).
	URL string `json:"url,omitempty"`
}

// IntakeURL is where the logs go.
func (c DatadogConfig) IntakeURL() string {
	if c.URL != "" {
		return c.URL
	}
	return "https://http-intake.logs." + c.Site + "/api/v2/logs"
}

// Timestamped is an event with its time, for formats that carry it apart.
type Timestamped interface{ When() time.Time }

func post(ctx context.Context, client *http.Client, target string, header http.Header, body []byte, what string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("siem: invalid URL")
	}
	req.Header = header
	req.Header.Set("User-Agent", "Og-Auth-Audit-Stream/1")
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, webhook.ErrBlockedAddress) {
			return webhook.ErrBlockedAddress
		}
		return errors.New("siem: could not reach " + what)
	}
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("siem: %s answered %d", what, res.StatusCode) // never the body: it may echo the token
	}
	return nil
}

// SendSplunk posts events to a Splunk HTTP Event Collector, one event
// object each, with the event's own time.
func SendSplunk(ctx context.Context, client *http.Client, cfg SplunkConfig, token string, events []any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, e := range events {
		item := map[string]any{"event": e, "sourcetype": "og-auth:audit", "source": "og-auth"}
		if ts, ok := e.(Timestamped); ok {
			item["time"] = float64(ts.When().UnixMicro()) / 1e6
		}
		if cfg.Index != "" {
			item["index"] = cfg.Index
		}
		if err := enc.Encode(item); err != nil {
			return err
		}
	}
	h := http.Header{}
	h.Set("Authorization", "Splunk "+token)
	h.Set("Content-Type", "application/json")
	return post(ctx, client, strings.TrimRight(cfg.URL, "/")+"/services/collector/event", h, buf.Bytes(), "Splunk")
}

// SendDatadog posts events to Datadog Logs as one JSON array.
func SendDatadog(ctx context.Context, client *http.Client, cfg DatadogConfig, apiKey string, events []any) error {
	items := make([]map[string]any, len(events))
	for i, e := range events {
		msg, err := json.Marshal(e)
		if err != nil {
			return err
		}
		items[i] = map[string]any{"ddsource": "og-auth", "service": "og-auth", "ddtags": "source:og-auth,kind:audit", "message": string(msg)}
	}
	body, err := json.Marshal(items)
	if err != nil {
		return err
	}
	h := http.Header{}
	h.Set("DD-API-KEY", apiKey)
	h.Set("Content-Type", "application/json")
	return post(ctx, client, cfg.IntakeURL(), h, body, "Datadog")
}
