package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"

	"github.com/og-auth/og-auth/server/internal/service"
)

// capture buffers a handler's response so it can be stored for replay.
type capture struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (c *capture) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *capture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	c.body.Write(b)
	return c.ResponseWriter.Write(b)
}

// idempotent runs fn at most once per Idempotency-Key (SDK-GO-5). A retry
// with the same key and body gets the original response, so a client that
// timed out can safely try again without creating a duplicate. Reusing a
// key with a different body is an error.
//
// The key is scoped to the caller and the route, so one caller can neither
// read nor collide with another's.
func (s *Server) idempotent(w http.ResponseWriter, r *http.Request, key *string, fn func(http.ResponseWriter, *http.Request)) {
	if key == nil || *key == "" {
		fn(w, r)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeProblem(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "The request body is too large.")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	h := sha256.New()
	for _, part := range []string{bearer(r), r.Method, r.URL.Path, *key} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	scopedKey := hex.EncodeToString(h.Sum(nil))
	bodySum := sha256.Sum256(body)
	requestHash := hex.EncodeToString(bodySum[:])

	stored, err := s.deps.Service.IdempotencyBegin(r.Context(), scopedKey, requestHash)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if stored != nil {
		w.Header().Set("Content-Type", stored.ContentType)
		w.Header().Set("Idempotent-Replayed", "true")
		w.WriteHeader(stored.Status)
		_, _ = w.Write(stored.Body)
		return
	}

	rec := &capture{ResponseWriter: w}
	fn(rec, r)
	// Client errors are deterministic and worth replaying; auth failures,
	// rate limits and server errors should be retried for real.
	replayable := rec.status < 500 && rec.status != http.StatusUnauthorized && rec.status != http.StatusForbidden && rec.status != http.StatusTooManyRequests
	if !replayable {
		s.deps.Service.IdempotencyFinish(r.Context(), scopedKey, nil)
		return
	}
	s.deps.Service.IdempotencyFinish(r.Context(), scopedKey, &service.IdempotentResponse{
		Status: rec.status, ContentType: w.Header().Get("Content-Type"), Body: rec.body.Bytes(), RequestHash: requestHash,
	})
}
