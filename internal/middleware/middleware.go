package middleware

import (
	"crypto/rand"
	"log/slog"
	"net/http"
	"time"

	"github.com/luizflm/auth-api-go/internal/json"
	"github.com/luizflm/auth-api-go/internal/logx"
	"golang.org/x/time/rate"
)

const requestIDHeader = "X-Request-ID"

// Apply assigns a request ID and logs each request before enforcing the rate limit.
func Apply(next http.Handler) http.Handler {
	return requestID(logging(rateLimit(next)))
}

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(requestIDHeader, rand.Text())
		next.ServeHTTP(w, r)
	})
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		logger := slog.With("request_id", w.Header().Get(requestIDHeader), "method", r.Method, "path", r.URL.Path)
		logger.Info("request started")
		next.ServeHTTP(w, r.WithContext(logx.WithLogger(r.Context(), logger)))
		logger.Info("request completed", "duration", time.Since(start))
	})
}

func rateLimit(next http.Handler) http.Handler {
	limiter := rate.NewLimiter(10, 20)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow() {
			json.WriteError(w, http.StatusTooManyRequests, "Rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}
