package service

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	idemPendingTTL = time.Minute
	idemResultTTL  = 24 * time.Hour
	idemPending    = "pending"
)

// IdempotentResponse is a stored response for an Idempotency-Key.
type IdempotentResponse struct {
	Status      int    `json:"s"`
	ContentType string `json:"c"`
	Body        []byte `json:"b"`
	RequestHash string `json:"h"`
}

var (
	errIdemInProgress = newError(http.StatusConflict, "request_in_progress", "A request with this Idempotency-Key is still being processed.")
	errIdemMismatch   = newError(http.StatusUnprocessableEntity, "idempotency_key_reused", "This Idempotency-Key was already used with a different request.")
)

func idemAAD(key string) []byte { return []byte("idem:" + key) }

// IdempotencyBegin claims key for a request. It returns a stored response
// to replay, or nil when the caller should run the request and then call
// IdempotencyFinish. Without Redis, requests simply run (no replay).
//
// scopedKey must already be bound to the caller and the endpoint.
func (s *Service) IdempotencyBegin(ctx context.Context, scopedKey, requestHash string) (*IdempotentResponse, error) {
	if s.Redis == nil {
		return nil, nil //nolint:nilnil // "nothing stored, go ahead" is a valid outcome
	}
	redisKey := "idem:" + scopedKey
	claimed, err := s.Redis.SetNX(ctx, redisKey, idemPending, idemPendingTTL).Result()
	if err != nil {
		s.Logger.WarnContext(ctx, "idempotency store unavailable; running request without replay protection", "err", err)
		return nil, nil //nolint:nilnil // see above
	}
	if claimed {
		return nil, nil //nolint:nilnil // see above
	}
	raw, err := s.Redis.Get(ctx, redisKey).Bytes()
	if err == redis.Nil || (err == nil && string(raw) == idemPending) { //nolint:errorlint // go-redis sentinel
		return nil, errIdemInProgress
	} else if err != nil {
		return nil, errIdemInProgress
	}
	// Stored responses can contain one-time secrets (a new API key), so
	// they are encrypted at rest in Redis.
	plain, err := s.Sealer.Open(ctx, raw, idemAAD(scopedKey))
	if err != nil {
		return nil, errIdemInProgress
	}
	var stored IdempotentResponse
	if json.Unmarshal(plain, &stored) != nil {
		return nil, errIdemInProgress
	}
	if stored.RequestHash != requestHash {
		return nil, errIdemMismatch
	}
	return &stored, nil
}

// IdempotencyFinish records the response for replay, or releases the key
// when res is nil (the request failed in a way worth retrying).
func (s *Service) IdempotencyFinish(ctx context.Context, scopedKey string, res *IdempotentResponse) {
	if s.Redis == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	redisKey := "idem:" + scopedKey
	if res == nil {
		s.Redis.Del(ctx, redisKey)
		return
	}
	plain, err := json.Marshal(res)
	if err != nil {
		s.Redis.Del(ctx, redisKey)
		return
	}
	sealed, err := s.Sealer.Seal(ctx, plain, idemAAD(scopedKey))
	if err != nil {
		s.Redis.Del(ctx, redisKey)
		return
	}
	s.Redis.Set(ctx, redisKey, sealed, idemResultTTL)
}
