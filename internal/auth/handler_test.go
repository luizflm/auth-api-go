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
)

type mockLoginService func(context.Context, loginRequest) (TokenPair, error)

func (login mockLoginService) Login(ctx context.Context, req loginRequest) (TokenPair, error) {
	return login(ctx, req)
}

func (mockLoginService) Logout(context.Context, string) error {
	panic("unexpected Logout call during login")
}

const validLoginBody = `{"email":"test@example.com","password":"test-password"}`

func TestLoginHandler(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(validLoginBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	service := mockLoginService(func(ctx context.Context, req loginRequest) (TokenPair, error) {
		return TokenPair{AccessToken: "test-token", RefreshToken: "test-refresh"}, nil
	})

	NewHandler(service).Login(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.JSONEq(t, `{"access_token":"test-token","token_type":"Bearer","expires_in":300,"refresh_token":"test-refresh"}`, rec.Body.String())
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
			calls := 0
			service := mockLoginService(func(context.Context, loginRequest) (TokenPair, error) {
				calls++
				return TokenPair{}, tt.serviceErr
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			NewHandler(service).Login(rec, req)

			if tt.serviceErr == nil {
				assert.Zero(t, calls)
			} else {
				assert.Equal(t, 1, calls)
			}
			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tt.wantError), rec.Body.String())
		})
	}
}
