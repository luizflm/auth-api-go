package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockAuthService struct {
	tokens               TokenPair
	err                  error
	loginCalls           int
	refreshCalls         int
	logoutCalls          int
	receivedRefreshToken string
}

func (m *mockAuthService) Login(context.Context, loginRequest) (TokenPair, error) {
	m.loginCalls++
	return m.tokens, m.err
}
func (m *mockAuthService) Refresh(_ context.Context, token string) (TokenPair, error) {
	m.refreshCalls++
	m.receivedRefreshToken = token
	return m.tokens, m.err
}
func (m *mockAuthService) Logout(_ context.Context, token string) error {
	m.logoutCalls++
	m.receivedRefreshToken = token
	return m.err
}

const validLoginBody = `{"email":"test@example.com","password":"test-password"}`

func TestLoginHandler(t *testing.T) {
	t.Setenv("ENV", "production")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(validLoginBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	service := &mockAuthService{tokens: TokenPair{AccessToken: "test-token", RefreshToken: "test-refresh"}}

	NewHandler(service).Login(rec, req)
	checkCookie(t, rec, "test-refresh", 604800, true)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.JSONEq(t, `{"access_token":"test-token","token_type":"Bearer","expires_in":300}`, rec.Body.String())
}

func TestLoginHandlerErrors(t *testing.T) {
	const invalid = "invalid login details"
	tests := []struct {
		name       string
		body       string
		serviceErr error
		wantStatus int
		wantError  string
	}{
		{"malformed JSON", `{"email":`, nil, http.StatusBadRequest, "invalid JSON"},
		{"missing email", `{"password":"test-password"}`, nil, http.StatusBadRequest, invalid},
		{"invalid email", strings.Replace(validLoginBody, "test@example.com", "invalid", 1), nil, http.StatusBadRequest, invalid},
		{"long email", strings.Replace(validLoginBody, "test@", strings.Repeat("a", 244)+"@", 1), nil, http.StatusBadRequest, invalid},
		{"missing password", `{"email":"test@example.com"}`, nil, http.StatusBadRequest, invalid},
		{"password exceeds 72 bytes", strings.Replace(validLoginBody, "test-password", strings.Repeat("é", 36)+"a", 1), nil, http.StatusBadRequest, invalid},
		{"invalid credentials", validLoginBody, fmt.Errorf("login: %w", ErrInvalidCredentials), http.StatusUnauthorized, "invalid email or password"},
		{"unexpected service error", validLoginBody, errors.New("database unavailable"), http.StatusInternalServerError, "internal server error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := &mockAuthService{err: tt.serviceErr}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			NewHandler(service).Login(rec, req)

			if tt.serviceErr == nil {
				assert.Zero(t, service.loginCalls)
			} else {
				assert.Equal(t, 1, service.loginCalls)
			}
			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tt.wantError), rec.Body.String())
		})
	}
}

func checkCookie(t *testing.T, rec *httptest.ResponseRecorder, value string, maxAge int, secure bool) {
	t.Helper()
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	c := cookies[0]
	assert.Equal(t, "refresh_token", c.Name)
	assert.Equal(t, value, c.Value)
	assert.Equal(t, "/api/v1", c.Path)
	assert.Empty(t, c.Domain)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, secure, c.Secure)
	assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
	assert.Equal(t, maxAge, c.MaxAge)
}

func TestLogoutHandler(t *testing.T) {
	t.Setenv("ENV", "production")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "old-refresh"})
	rec := httptest.NewRecorder()
	service := &mockAuthService{}

	NewHandler(service).Logout(rec, req)
	checkCookie(t, rec, "", -1, true)

	assert.Equal(t, 1, service.logoutCalls)
	assert.Equal(t, "old-refresh", service.receivedRefreshToken)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Empty(t, rec.Body.String())
}

func TestLogoutHandlerErrors(t *testing.T) {
	tests := []struct {
		name       string
		cookie     *http.Cookie
		serviceErr error
		wantCalls  int
		wantStatus int
		wantError  string
	}{
		{"body only", nil, nil, 0, http.StatusUnauthorized, "invalid refresh token"},
		{"empty refresh token", &http.Cookie{Name: "refresh_token"}, nil, 0, http.StatusUnauthorized, "invalid refresh token"},
		{"invalid refresh token", &http.Cookie{Name: "refresh_token", Value: "old-refresh"}, fmt.Errorf("logout: %w", ErrInvalidRefreshToken), 1, http.StatusBadRequest, "invalid refresh token"},
		{"unexpected service error", &http.Cookie{Name: "refresh_token", Value: "old-refresh"}, errors.New("database unavailable"), 1, http.StatusInternalServerError, "internal server error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := &mockAuthService{err: tt.serviceErr}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/logout", strings.NewReader(`{"refresh_token":"ignored"}`))
			if tt.cookie != nil {
				req.AddCookie(tt.cookie)
			}
			rec := httptest.NewRecorder()

			NewHandler(service).Logout(rec, req)

			assert.Empty(t, rec.Header().Get("Set-Cookie"))
			assert.Equal(t, tt.wantCalls, service.logoutCalls)
			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tt.wantError), rec.Body.String())
		})
	}
}

func TestRefreshHandler(t *testing.T) {
	t.Setenv("ENV", "development")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/refresh", nil)
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "old-refresh"})
	rec := httptest.NewRecorder()
	service := &mockAuthService{tokens: TokenPair{AccessToken: "new-access", RefreshToken: "new-refresh"}}

	NewHandler(service).Refresh(rec, req)
	checkCookie(t, rec, "new-refresh", 604800, false)

	assert.Equal(t, "old-refresh", service.receivedRefreshToken)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.JSONEq(t, `{"access_token":"new-access","expires_in":300}`, rec.Body.String())
}

func TestRefreshHandlerErrors(t *testing.T) {
	tests := []struct {
		name       string
		cookie     *http.Cookie
		serviceErr error
		wantCalls  int
		wantStatus int
		wantError  string
	}{
		{"body only", nil, nil, 0, http.StatusUnauthorized, "invalid refresh token"},
		{"empty refresh token", &http.Cookie{Name: "refresh_token"}, nil, 0, http.StatusUnauthorized, "invalid refresh token"},
		{"invalid refresh token", &http.Cookie{Name: "refresh_token", Value: "old-refresh"}, fmt.Errorf("refresh: %w", ErrInvalidRefreshToken), 1, http.StatusUnauthorized, "invalid refresh token"},
		{"unexpected service error", &http.Cookie{Name: "refresh_token", Value: "old-refresh"}, errors.New("database unavailable"), 1, http.StatusInternalServerError, "internal server error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := &mockAuthService{err: tt.serviceErr}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/refresh", strings.NewReader(`{"refresh_token":"ignored"}`))
			if tt.cookie != nil {
				req.AddCookie(tt.cookie)
			}
			rec := httptest.NewRecorder()

			NewHandler(service).Refresh(rec, req)

			assert.Empty(t, rec.Header().Get("Set-Cookie"))
			assert.Equal(t, tt.wantCalls, service.refreshCalls)
			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tt.wantError), rec.Body.String())
		})
	}
}
