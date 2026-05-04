package ratelimit

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

type Limiter struct {
	rdb    *redis.Client
	window time.Duration
	max    int
}

func New(rdb *redis.Client, window time.Duration, max int) *Limiter {
	return &Limiter{rdb: rdb, window: window, max: max}
}

// Middleware enforces a fixed-window counter per (route, key). The key is the
// authenticated user-id when present, else the client IP.
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := identifier(r)
		bucket := "rl:" + key + ":" + bucketStamp(l.window)

		ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
		defer cancel()

		pipe := l.rdb.Pipeline()
		incr := pipe.Incr(ctx, bucket)
		pipe.Expire(ctx, bucket, l.window)
		if _, err := pipe.Exec(ctx); err != nil {
			// Redis unavailable: fail-open rather than blocking all traffic.
			next.ServeHTTP(w, r)
			return
		}
		count := incr.Val()

		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(l.max))
		w.Header().Set("X-RateLimit-Remaining", strconv.FormatInt(int64(l.max)-count, 10))

		if count > int64(l.max) {
			w.Header().Set("Retry-After", strconv.Itoa(int(l.window.Seconds())))
			http.Error(w, `{"error":"rate_limited"}`, http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bucketStamp(window time.Duration) string {
	return strconv.FormatInt(time.Now().Unix()/int64(window.Seconds()), 10)
}

func identifier(r *http.Request) string {
	if uid, ok := r.Context().Value(userIDKey{}).(string); ok && uid != "" {
		return "u:" + uid
	}
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		return "ip:" + ip
	}
	return "ip:" + r.RemoteAddr
}

type userIDKey struct{}

func WithUserID(r *http.Request, id string) *http.Request {
	ctx := context.WithValue(r.Context(), userIDKey{}, id)
	return r.WithContext(ctx)
}
