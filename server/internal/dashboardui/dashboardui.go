// Package dashboardui serves the admin dashboard, built from /dashboard,
// and the hosted sign-in pages, built from /hosted. Both are embedded into
// the binary so a deployment is one file.
package dashboardui

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:dist all:hosted
var embedded embed.FS

// contentSecurityPolicy for the dashboard (SEC-14). Scripts and network
// calls are same-origin only. Inline styles are allowed because the UI
// components theme themselves with style attributes; inline scripts are not.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: https:; font-src 'self'; connect-src 'self'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

const notBuilt = `<!doctype html><meta charset="utf-8"><title>Og-Auth</title>
<body style="font-family:system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem;line-height:1.5">
<h1>Dashboard not included in this build</h1>
<p>This binary was built without the admin dashboard. Build it with <code>make build</code>, or use the published Docker image.</p>`

const hostedNotBuilt = `<!doctype html><meta charset="utf-8"><title>Sign in</title>
<body style="font-family:system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem;line-height:1.5">
<h1>Sign-in pages not included in this build</h1>
<p>This binary was built without the hosted sign-in pages. Build it with <code>make build</code>, or use the published Docker image.</p>`

// Handler serves the dashboard under prefix (for example "/dashboard").
func Handler(prefix string) http.Handler {
	dist, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err) // the embed directive guarantees the directory exists
	}
	return handler(prefix, dist)
}

// HostedHandler serves the hosted sign-in pages under prefix ("/hosted").
func HostedHandler(prefix string) http.Handler {
	dist, err := fs.Sub(embedded, "hosted")
	if err != nil {
		panic(err)
	}
	return serve(prefix, dist, hostedNotBuilt)
}

// LandingHandler serves the landing page (built with the dashboard) at /.
// Its scripts and styles load from /dashboard/assets/. Without a built
// dashboard it sends visitors to /dashboard/, which explains what's missing.
func LandingHandler() http.Handler {
	page, err := fs.ReadFile(embedded, "dist/landing.html")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err != nil {
			http.Redirect(w, r, "/dashboard/", http.StatusFound)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		_, _ = w.Write(page)
	})
}

func handler(prefix string, dist fs.FS) http.Handler { return serve(prefix, dist, notBuilt) }

func serve(prefix string, dist fs.FS, notBuiltPage string) http.Handler {
	files := http.StripPrefix(prefix, http.FileServerFS(dist))
	_, statErr := fs.Stat(dist, "index.html")
	built := statErr == nil

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		path := strings.TrimPrefix(r.URL.Path, prefix)
		if path == "" {
			// Relative asset URLs need the trailing slash.
			http.Redirect(w, r, prefix+"/", http.StatusMovedPermanently)
			return
		}
		if !built {
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(notBuiltPage))
			return
		}
		if strings.HasPrefix(path, "/assets/") {
			// Vite gives assets content-hashed names, so they never change.
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			// index.html must be revalidated so a new release is picked up.
			h.Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}
