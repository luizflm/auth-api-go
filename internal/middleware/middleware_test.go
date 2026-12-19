package middleware_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luizflm/auth-api-go/internal/auth"
	"github.com/luizflm/auth-api-go/internal/logx"
	"github.com/luizflm/auth-api-go/internal/middleware"
	"github.com/stretchr/testify/require"
)

func TestRequireAuth(t *testing.T) {
	t.Setenv("JWT_SECRET", "middleware-test-key")
	access, err := auth.GenerateAccessToken(42)
	require.NoError(t, err)
	refresh, err := auth.GenerateRefreshToken(42)
	require.NoError(t, err)

	calls := 0
	handler := middleware.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		token, ok := auth.AccessTokenFromContext(r.Context())
		require.True(t, ok)
		require.Equal(t, access.Raw, token.Raw)
		require.Equal(t, access.Claims.ID, token.Claims.ID)
		require.Equal(t, "42", token.Claims.Subject)
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, header := range []string{"", "Basic credentials", "Bearer ", "Bearer invalid", "Bearer " + refresh.Raw} {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set("Authorization", header)
		require.Equal(t, http.StatusUnauthorized, serve(handler, req).Code)
	}
	require.Zero(t, calls)
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+access.Raw)
	require.Equal(t, http.StatusNoContent, serve(handler, req).Code)
	require.Equal(t, 1, calls)
}

func TestApplyGeneratesANewRequestIDForEachRequest(t *testing.T) {
	handler := middleware.Apply(http.NewServeMux())
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-Request-ID", "client-id")

	first := serve(handler, request).Header().Get("X-Request-ID")
	second := serve(handler, request).Header().Get("X-Request-ID")

	require.NotEmpty(t, first)
	require.NotEmpty(t, second)
	require.NotEqual(t, "client-id", first)
	require.NotEqual(t, first, second)
}

func TestApplyLogsTheRequestIDInMiddlewareAndHandler(t *testing.T) {
	logs := captureLogs(t)
	handler := middleware.Apply(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logx.FromContext(r.Context()).Info("inside handler")
	}))

	request := httptest.NewRequest(http.MethodPost, "/register?key=private-value", nil)
	response := serve(handler, request)

	require.NotContains(t, logs.String(), "private-value")
	requireRequestLogs(t, logs, request, response, "request started", "inside handler", "request completed")
}

func TestApplyCORS(t *testing.T) {
	const origin = "http://localhost:5173"
	calls := 0
	handler := middleware.Apply(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))

	preflight := httptest.NewRequest(http.MethodOptions, "/register", nil)
	preflight.Header.Set("Origin", origin)
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	preflight.Header.Set("Access-Control-Request-Headers", "content-type, authorization")
	response := serve(handler, preflight)

	require.Zero(t, calls)
	require.Equal(t, http.StatusNoContent, response.Code)
	require.Empty(t, response.Body.String())
	headers := response.Result().Header
	require.Equal(t, "true", headers.Get("Access-Control-Allow-Credentials"))
	require.Equal(t, origin, headers.Get("Access-Control-Allow-Origin"))
	require.Equal(t, "GET, POST", headers.Get("Access-Control-Allow-Methods"))
	require.Equal(t, "Content-Type, Authorization", headers.Get("Access-Control-Allow-Headers"))

	request := httptest.NewRequest(http.MethodPost, "/register", nil)
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-site")
	response = serve(handler, request)
	require.Equal(t, 1, calls)
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, origin, response.Result().Header.Get("Access-Control-Allow-Origin"))

	require.Equal(t, "true", response.Header().Get("Access-Control-Allow-Credentials"))
	require.Contains(t, response.Header().Values("Vary"), "Origin")

	preflight.Header.Set("Origin", "https://other.example.com")
	response = serve(handler, preflight)
	require.Equal(t, 2, calls)
	require.Empty(t, response.Result().Header.Get("Access-Control-Allow-Origin"))
	require.Empty(t, response.Result().Header.Get("Access-Control-Allow-Methods"))
	require.Empty(t, response.Result().Header.Get("Access-Control-Allow-Headers"))
}

func TestApplyCSRF(t *testing.T) {
	handler := middleware.Apply(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("blocked request reached handler")
	}))
	request := httptest.NewRequest(http.MethodPost, "/register", nil)
	request.Header.Set("Origin", "https://other.example.com")
	for _, site := range []string{"same-site", "cross-site", ""} {
		request.Header.Set("Sec-Fetch-Site", site)
		response := serve(handler, request)
		require.Equal(t, http.StatusForbidden, response.Code)
		require.Empty(t, response.Header().Get("Access-Control-Allow-Credentials"))
		require.Contains(t, response.Header().Values("Vary"), "Origin")
	}
}

func TestApplyLogsRateLimitedRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		handler := middleware.Apply(http.NewServeMux())
		request := httptest.NewRequest(http.MethodPost, "/register", nil)
		for range 20 {
			serve(handler, request)
		}
		logs.Reset() // Inspect only the rejected request.

		response := serve(handler, request)

		require.Equal(t, http.StatusTooManyRequests, response.Code)
		requireRequestLogs(t, logs, request, response, "request started", "request completed")
	})
}

func TestApplyRateLimitBurstAndRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		handler := middleware.Apply(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusCreated)
		}))
		request := httptest.NewRequest(http.MethodPost, "/register", nil)
		for range 20 {
			require.Equal(t, http.StatusCreated, serve(handler, request).Code)
		}

		rejected := serve(handler, request)
		require.Equal(t, http.StatusTooManyRequests, rejected.Code)
		require.Equal(t, "application/json", rejected.Result().Header.Get("Content-Type"))
		require.JSONEq(t, `{"error":"Rate limit exceeded"}`, rejected.Body.String())

		// At 10 requests per second, one more request is allowed after 100 ms.
		time.Sleep(99 * time.Millisecond)
		require.Equal(t, http.StatusTooManyRequests, serve(handler, request).Code)
		time.Sleep(time.Millisecond)
		require.Equal(t, http.StatusCreated, serve(handler, request).Code)
		require.Equal(t, http.StatusTooManyRequests, serve(handler, request).Code)
		require.Equal(t, 21, calls, "only accepted requests should reach the handler")
	})
}

func serve(handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	original := slog.Default()
	t.Cleanup(func() { slog.SetDefault(original) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	return &logs
}

func requireRequestLogs(t *testing.T, logs *bytes.Buffer, request *http.Request, response *httptest.ResponseRecorder, messages ...string) {
	t.Helper()
	id := response.Result().Header.Get("X-Request-ID")
	require.NotEmpty(t, id)

	lines := bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n"))
	require.Len(t, lines, len(messages))
	for i, message := range messages {
		var record map[string]any
		require.NoError(t, json.Unmarshal(lines[i], &record))
		require.Equal(t, message, record["msg"])
		require.Equal(t, id, record["request_id"], message)
		require.Equal(t, request.Method, record["method"], message)
		require.Equal(t, request.URL.Path, record["path"], message)
		if message == "request completed" {
			require.Contains(t, record, "duration")
		}
	}
}
