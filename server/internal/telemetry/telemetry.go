// Package telemetry sets up OpenTelemetry tracing (§9.4.2): spans for HTTP
// requests, SQL, Redis and background jobs, exported over OTLP/HTTP.
//
// What spans may carry is deliberately narrow. HTTP spans have the method,
// route pattern, path, status and client address, but never query strings,
// headers or bodies. SQL spans have the statement text, never parameters.
// Redis spans have the command name, never its arguments, which can be
// sealed tokens. Outbound calls (identity providers, webhooks) are not
// instrumented, so their URLs, which can hold codes, never reach a span.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/extra/redisotel/v9"
	"github.com/redis/go-redis/v9"
	"github.com/riverqueue/river/rivertype"
	"github.com/riverqueue/rivercontrib/otelriver"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/og-auth/og-auth/server/internal/config"
)

// Tracing is the configured tracer provider; the zero value is disabled.
type Tracing struct {
	provider *sdktrace.TracerProvider
}

// Enabled reports whether spans are exported.
func (t *Tracing) Enabled() bool { return t != nil && t.provider != nil }

// Setup starts exporting traces when cfg.Endpoint is set and installs the
// global tracer provider and W3C trace-context propagation. With no
// endpoint it returns a disabled Tracing and installs nothing.
func Setup(ctx context.Context, cfg config.OTel, version string) (*Tracing, error) {
	if cfg.Endpoint == "" {
		return &Tracing{}, nil
	}
	headers, err := parseHeaders(cfg.Headers.Reveal())
	if err != nil {
		return nil, err
	}
	exporter, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(cfg.Endpoint), otlptracehttp.WithHeaders(headers))
	if err != nil {
		return nil, fmt.Errorf("telemetry: exporter: %w", err)
	}
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(
		semconv.ServiceName(cfg.ServiceName), semconv.ServiceVersion(version)))
	if err != nil {
		return nil, fmt.Errorf("telemetry: resource: %w", err)
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(float64(cfg.SamplePercent)/100))),
	)
	otel.SetTracerProvider(tp)
	// Trace context only: baggage from callers is not propagated.
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return &Tracing{provider: tp}, nil
}

// parseHeaders reads "k=v,k2=v2". Errors never echo the values.
func parseHeaders(raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(raw, ",") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, errors.New("telemetry: otel.headers must look like key=value,key2=value2")
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}

// Shutdown flushes pending spans, waiting at most five seconds. Spans are
// flushed even when shutdown was triggered by ctx being cancelled.
func (t *Tracing) Shutdown(ctx context.Context) error {
	if !t.Enabled() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return t.provider.Shutdown(ctx)
}

// Pool adds SQL spans to a pool config: statement text, no parameters.
func (t *Tracing) Pool(cfg *pgxpool.Config) {
	if t.Enabled() {
		cfg.ConnConfig.Tracer = otelpgx.NewTracer(otelpgx.WithTracerProvider(t.provider))
	}
}

// Redis adds spans to a client: command names, no arguments.
func (t *Tracing) Redis(c *redis.Client) error {
	if !t.Enabled() {
		return nil
	}
	return redisotel.InstrumentTracing(c, redisotel.WithTracerProvider(t.provider), redisotel.WithDBStatement(false))
}

// JobMiddleware is River middleware that spans each job, or nil.
func (t *Tracing) JobMiddleware() rivertype.Middleware {
	if !t.Enabled() {
		return nil
	}
	return otelriver.NewMiddleware(&otelriver.MiddlewareConfig{TracerProvider: t.provider})
}

// Handler wraps the HTTP API: one server span per request, named after
// the route pattern once routing has matched it.
func (t *Tracing) Handler(h http.Handler) http.Handler {
	if !t.Enabled() {
		return h
	}
	return otelhttp.NewHandler(h, "http.request",
		otelhttp.WithTracerProvider(t.provider),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method }),
	)
}

// RouteName is chi middleware, run inside the router, that renames the
// request span to "METHOD /route/{pattern}" after the handler runs.
func RouteName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		span := trace.SpanFromContext(r.Context())
		if !span.IsRecording() {
			return
		}
		if rc := chi.RouteContext(r.Context()); rc != nil {
			if pattern := rc.RoutePattern(); pattern != "" {
				span.SetName(r.Method + " " + pattern)
				span.SetAttributes(attribute.String("http.route", pattern))
			}
		}
	})
}
