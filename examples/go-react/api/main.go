// Command api is the example resource server: a small chi API whose routes
// are protected by the Og-Auth Go SDK.
//
//	OGAUTH_ISSUER=http://localhost:8080 OGAUTH_APP_ID=<app id> \
//	OGAUTH_API_KEY=<key with revocations:read> go run .
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	ogauth "github.com/og-auth/og-auth-go"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	cfg := ogauth.Config{
		Issuer:   env("OGAUTH_ISSUER", "http://localhost:8080"),
		Audience: os.Getenv("OGAUTH_APP_ID"),
		Logger:   logger,
	}
	// With an API key, revoked sessions are rejected within seconds instead
	// of when their access token expires.
	if key := os.Getenv("OGAUTH_API_KEY"); key != "" {
		cfg.Strict, cfg.APIKey = true, key
	}
	startCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	verifier, err := ogauth.NewVerifier(startCtx, cfg)
	cancel()
	if err != nil {
		logger.Error("cannot start", "err", err)
		os.Exit(1)
	}
	defer verifier.Close()

	srv := &http.Server{
		Addr:              env("ADDR", "127.0.0.1:8090"),
		Handler:           routes(verifier, env("WEB_ORIGIN", "http://localhost:5173")),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	logger.Info("example API listening", "addr", srv.Addr, "strict", cfg.Strict)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("serve", "err", err)
		os.Exit(1)
	}
}

func routes(v *ogauth.Verifier, webOrigin string) http.Handler {
	r := chi.NewRouter()
	r.Use(cors(webOrigin))
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	r.Group(func(r chi.Router) {
		r.Use(v.Middleware())
		r.Get("/api/me", func(w http.ResponseWriter, r *http.Request) {
			claims, _ := ogauth.FromContext(r.Context())
			writeJSON(w, map[string]any{
				"user_id": claims.Subject, "session_id": claims.SessionID, "mfa": claims.HasMFA(),
				"expires_at": claims.ExpiresAt,
			})
		})
		r.Get("/api/orders", func(w http.ResponseWriter, r *http.Request) {
			claims, _ := ogauth.FromContext(r.Context())
			writeJSON(w, map[string]any{"orders": ordersFor(claims.Subject)})
		})
		// Sensitive routes can demand a second factor.
		r.With(ogauth.RequireMFA()).Post("/api/payouts", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, map[string]any{"status": "scheduled"})
		})
	})
	return r
}

type order struct {
	ID    string `json:"id"`
	Item  string `json:"item"`
	Total string `json:"total"`
}

func ordersFor(userID string) []order {
	return []order{
		{ID: "ord_" + userID[:min(8, len(userID))] + "_1", Item: "Kente notebook", Total: "GH₵ 85.00"},
		{ID: "ord_" + userID[:min(8, len(userID))] + "_2", Item: "Shea butter set", Total: "GH₵ 120.00"},
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// cors lets the example web app call this API with a bearer token. No
// cookies are involved, so credentials stay off.
func cors(origin string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Origin") == origin {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				if r.Method == http.MethodOptions {
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
