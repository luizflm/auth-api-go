package middleware

import (
	"crypto/rand"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/luizflm/auth-api-go/internal/auth"
	"github.com/luizflm/auth-api-go/internal/json"
	"github.com/luizflm/auth-api-go/internal/logx"
	"golang.org/x/time/rate"
)

const requestIDHeader = "X-Request-ID"

func Apply(next http.Handler) http.Handler {
	allowedOrigins := []string{"http://localhost:5173"}
	handler := csrf(rateLimit(next), allowedOrigins)
	return requestID(logging(cors(handler, allowedOrigins)))
}

func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" {
			json.WriteError(w, http.StatusUnauthorized, "No token provided")
			return
		}

		claims, err := auth.Verify(raw)
		if err != nil {
			json.WriteError(w, http.StatusUnauthorized, err.Error())
			return
		}
		if claims.Type != auth.AccessTokenType {
			json.WriteError(w, http.StatusUnauthorized, "invalid access token")
			return
		}

		ctx := auth.WithAccessToken(r.Context(), auth.SignedToken{Raw: raw, Claims: claims})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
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

func csrf(next http.Handler, allowedOrigins []string) http.Handler {
	protection := http.NewCrossOriginProtection()
	for _, origin := range allowedOrigins {
		if err := protection.AddTrustedOrigin(origin); err != nil {
			panic(err)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := protection.Check(r); err != nil {
			json.WriteError(w, http.StatusForbidden, "cross-origin request denied")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func cors(next http.Handler, allowedOrigins []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		origin := r.Header.Get("Origin")
		h.Add("Vary", "Origin")
		if slices.Contains(allowedOrigins, origin) {
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Origin", origin)
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				h.Set("Access-Control-Allow-Methods", "GET, POST")
				h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
