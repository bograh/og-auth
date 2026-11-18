// Command go-worker is a background service that calls the Acme Tasks API as
// itself, with no user involved: it gets machine-to-machine tokens through
// the OAuth 2.0 client credentials grant (ogauth.ClientCredentials) and
// reads GET /internal/summary, which only accepts machine tokens with the
// tasks:report scope.
//
//	OGAUTH_ISSUER=http://localhost:8080 \
//	OGAUTH_M2M_CLIENT_ID=<machine app id> OGAUTH_M2M_CLIENT_SECRET=<secret> \
//	TASKS_API_URL=http://localhost:8091 go run . -every 30s
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	ogauth "github.com/og-auth/og-auth-go"
)

func main() {
	every := flag.Duration("every", 0, "repeat at this interval (e.g. 30s); 0 runs once")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	cfg, err := configFromEnv()
	if err != nil {
		logger.Error("configuration", "err", err)
		os.Exit(2)
	}
	w := newWorker(cfg, logger)

	for {
		if err := w.report(ctx, os.Stdout); err != nil {
			logger.Error("report", "err", err)
			if *every == 0 {
				os.Exit(1)
			}
		}
		if *every == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*every):
		}
	}
}

type config struct {
	Issuer, ClientID, ClientSecret, TasksAPI string
}

func configFromEnv() (config, error) {
	c := config{
		Issuer:       env("OGAUTH_ISSUER", "http://localhost:8080"),
		ClientID:     os.Getenv("OGAUTH_M2M_CLIENT_ID"),
		ClientSecret: os.Getenv("OGAUTH_M2M_CLIENT_SECRET"),
		TasksAPI:     env("TASKS_API_URL", "http://localhost:8091"),
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return c, errors.New("set OGAUTH_M2M_CLIENT_ID and OGAUTH_M2M_CLIENT_SECRET (examples/setup.mjs writes them to examples/.env.demo)")
	}
	return c, nil
}

type worker struct {
	tokens *ogauth.ClientCredentials
	api    string
	http   *http.Client
	logger *slog.Logger
}

func newWorker(c config, logger *slog.Logger) *worker {
	hc := &http.Client{Timeout: 10 * time.Second}
	return &worker{
		tokens: &ogauth.ClientCredentials{
			Issuer:       c.Issuer,
			ClientID:     c.ClientID,
			ClientSecret: c.ClientSecret,
			// Ask only for what this job needs, not every allowed scope.
			Scopes: []string{"tasks:report"},
			// Logs each trip to the token endpoint, so you can watch the
			// SDK reuse one token across runs until it nears expiry.
			HTTPClient: &http.Client{Timeout: 10 * time.Second, Transport: logTokenRequests{logger}},
		},
		api:    strings.TrimRight(c.TasksAPI, "/"),
		http:   hc,
		logger: logger,
	}
}

type summary struct {
	GeneratedAt   int64 `json:"generated_at"`
	Organizations []struct {
		OrgID string `json:"org_id"`
		Total int    `json:"total"`
		Done  int    `json:"done"`
	} `json:"organizations"`
}

// report fetches the summary and prints it as a table.
func (w *worker) report(ctx context.Context, out io.Writer) error {
	token, err := w.tokens.Token(ctx) // cached until shortly before it expires
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.api+"/internal/summary", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := w.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var p struct{ Code, Detail string }
		_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&p)
		return fmt.Errorf("tasks API answered %d %s: %s", res.StatusCode, p.Code, p.Detail)
	}
	var s summary
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&s); err != nil {
		return fmt.Errorf("summary: %w", err)
	}

	fmt.Fprintf(out, "Tasks summary at %s\n", time.Unix(s.GeneratedAt, 0).Format(time.RFC3339))
	if len(s.Organizations) == 0 {
		fmt.Fprintln(out, "  No tasks yet.")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  ORGANIZATION\tTOTAL\tDONE\tOPEN")
	for _, o := range s.Organizations {
		fmt.Fprintf(tw, "  %s\t%d\t%d\t%d\n", o.OrgID, o.Total, o.Done, o.Total-o.Done)
	}
	return tw.Flush()
}

type logTokenRequests struct{ logger *slog.Logger }

func (l logTokenRequests) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		l.logger.Info("fetched a machine token", "endpoint", r.URL.Path, "status", res.StatusCode)
	}
	return res, err
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
