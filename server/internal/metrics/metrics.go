// Package metrics exposes Prometheus metrics (PRD §9.4.1). They are served
// on a separate listener (server.metrics_addr), never on the public port.
package metrics

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	// Registry holds every Og-Auth metric plus the Go and process collectors.
	// Registry is exported for instrumentation; see its Help text.
	Registry = prometheus.NewRegistry()

	// HTTPRequests is exported for instrumentation; see its Help text.
	HTTPRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ogauth_http_requests_total", Help: "HTTP requests by route pattern, method and status.",
	}, []string{"route", "method", "status"})
	// HTTPDuration is exported for instrumentation; see its Help text.
	HTTPDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "ogauth_http_request_duration_seconds", Help: "HTTP request latency by route pattern.",
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5},
	}, []string{"route"})
	// SignIns is exported for instrumentation; see its Help text.
	SignIns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ogauth_sign_ins_total", Help: "Sign-in attempts by method (password, magic_link, passkey, social, mfa) and result.",
	}, []string{"method", "result"})
	// Refreshes is exported for instrumentation; see its Help text.
	Refreshes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ogauth_token_refreshes_total", Help: "Refresh-token exchanges by result.",
	}, []string{"result"})
	// TokenReuse is exported for instrumentation; see its Help text.
	TokenReuse = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "ogauth_refresh_token_reuse_total", Help: "Rotated refresh tokens presented again (possible theft); each revokes a session.",
	})
	// Revocations is exported for instrumentation; see its Help text.
	Revocations = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ogauth_revocations_total", Help: "Sessions revoked, by reason.",
	}, []string{"reason"})
	// RateLimited is exported for instrumentation; see its Help text.
	RateLimited = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ogauth_rate_limited_total", Help: "Requests refused by a rate limit, by scope.",
	}, []string{"scope"})
	// WebhookDeliveries is exported for instrumentation; see its Help text.
	WebhookDeliveries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ogauth_webhook_deliveries_total", Help: "Webhook delivery attempts by outcome (succeeded, failed, dead).",
	}, []string{"outcome"})
	// WebhookLag is exported for instrumentation; see its Help text.
	WebhookLag = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "ogauth_webhook_delivery_lag_seconds", Help: "Time from event to successful delivery.",
		Buckets: []float64{.1, .5, 1, 5, 30, 60, 300, 1800, 3600, 21600, 86400},
	})
	// DependencyLatency is exported for instrumentation; see its Help text.
	DependencyLatency = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "ogauth_dependency_ping_seconds", Help: "Readiness-check latency to PostgreSQL and Redis.",
		Buckets: []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .5, 1},
	}, []string{"dependency"})
	// RevocationStreams is exported for instrumentation; see its Help text.
	RevocationStreams = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "ogauth_revocation_streams", Help: "SDK revocation streams connected to this node.",
	})
)

func init() {
	Registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		HTTPRequests, HTTPDuration, SignIns, Refreshes, TokenReuse, Revocations, RateLimited,
		WebhookDeliveries, WebhookLag, DependencyLatency, RevocationStreams)
}

// Handler serves the metrics in the Prometheus text format.
func Handler() http.Handler {
	return promhttp.HandlerFor(Registry, promhttp.HandlerOpts{Registry: Registry})
}

// Serve runs the metrics listener until ctx is cancelled.
func Serve(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", Handler())
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
