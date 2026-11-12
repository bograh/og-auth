package dashboardui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func get(h http.Handler, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func TestServesBuiltDashboard(t *testing.T) {
	h := handler("/dashboard", fstest.MapFS{
		"index.html":             {Data: []byte(`<!doctype html><script type="module" src="/dashboard/assets/index-abc123.js"></script>`)},
		"assets/index-abc123.js": {Data: []byte(`console.log("app")`)},
	})

	index := get(h, "GET", "/dashboard/")
	if index.Code != 200 || !strings.Contains(index.Body.String(), "index-abc123.js") {
		t.Fatalf("index: %d %s", index.Code, index.Body)
	}
	if cc := index.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("index.html must be revalidated on every load, Cache-Control = %q", cc)
	}
	csp := index.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "connect-src 'self'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	// Inline or third-party scripts must never be allowed.
	if script := csp[strings.Index(csp, "script-src"):strings.Index(csp, "; style-src")]; strings.Contains(script, "unsafe") || strings.Contains(script, "http") || strings.Contains(script, "*") {
		t.Errorf("script-src is too permissive: %s", script)
	}

	asset := get(h, "GET", "/dashboard/assets/index-abc123.js")
	if asset.Code != 200 || !strings.Contains(asset.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d cache=%q", asset.Code, asset.Header().Get("Cache-Control"))
	}
	if ct := asset.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("asset content type = %q", ct)
	}

	if w := get(h, "GET", "/dashboard"); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/dashboard/" {
		t.Errorf("missing trailing slash: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := get(h, "GET", "/dashboard/assets/missing.js"); w.Code != 404 {
		t.Errorf("missing asset: %d", w.Code)
	}
	if w := get(h, "POST", "/dashboard/"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
	// Path traversal out of the embedded directory.
	for _, p := range []string{"/dashboard/../../etc/passwd", "/dashboard/assets/..%2f..%2fsecret"} {
		if w := get(h, "GET", p); w.Code == 200 && !strings.Contains(w.Body.String(), "index-abc123") {
			t.Errorf("%s served unexpected content: %s", p, w.Body)
		}
	}
}

func TestExplainsWhenTheDashboardWasNotBuilt(t *testing.T) {
	h := handler("/dashboard", fstest.MapFS{".gitkeep": {}})
	w := get(h, "GET", "/dashboard/")
	if w.Code != 404 || !strings.Contains(w.Body.String(), "built without the admin dashboard") {
		t.Fatalf("unbuilt: %d %s", w.Code, w.Body)
	}
}

func TestEmbeddedDirectoryIsUsable(t *testing.T) {
	// Whatever state dist is in (placeholder or a real build), the handler works.
	if w := get(Handler("/dashboard"), "GET", "/dashboard/"); w.Code != 200 && w.Code != 404 {
		t.Fatalf("status %d", w.Code)
	}
}

func TestLandingHandler(t *testing.T) {
	h := LandingHandler()
	w := get(h, "GET", "/")
	switch w.Code {
	case http.StatusOK: // built: the page, under the dashboard's CSP
		if !strings.Contains(w.Body.String(), "<div id=\"root\">") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("landing page: %s %v", w.Body, w.Header())
		}
	case http.StatusFound: // not built: off to the dashboard's explanation
		if w.Header().Get("Location") != "/dashboard/" {
			t.Fatalf("redirect to %q", w.Header().Get("Location"))
		}
	default:
		t.Fatalf("GET /: %d", w.Code)
	}
	if w := get(h, "POST", "/"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}
