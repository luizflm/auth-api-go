package user

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

type mockUserService struct {
	createUser func(context.Context, createUserRequest) (User, error)
}

func (m mockUserService) CreateUser(ctx context.Context, req createUserRequest) (User, error) {
	return m.createUser(ctx, req)
}

func TestCreateUserHandler(t *testing.T) {
	body := `{"name":"Test User","email":"test@example.com","password":"test-password"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	created := User{ID: 1, Name: "Test User", Email: "test@example.com", Password: "stored-hash"}
	mockService := mockUserService{
		createUser: func(ctx context.Context, got createUserRequest) (User, error) {
			return created, nil
		},
	}

	NewHandler(mockService).CreateUser(rec, req)

	assert.Equal(t, http.StatusCreated, rec.Code)

	var response User
	if assert.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response)) {
		assert.Equal(t, created.ID, response.ID)
		assert.Equal(t, created.Name, response.Name)
		assert.Equal(t, created.Email, response.Email)
		assert.Equal(t, "", response.Password)
	}
}

func TestCreateUserHandlerErrors(t *testing.T) {
	const validBody = `{"name":"Test User","email":"test@example.com","password":"test-password"}`
	const suffix = "@example.com"
	longEmail := strings.Repeat("a", 256-len(suffix)) + suffix
	tests := []struct {
		name       string
		body       string
		serviceErr error
		wantStatus int
		wantError  string
	}{
		{name: "malformed JSON", body: `{"name":`, wantStatus: http.StatusBadRequest},
		{name: "invalid email", body: `{"name":"Test User","email":"invalid","password":"test-password"}`, wantStatus: http.StatusBadRequest},
		{
			name:       "email exceeds 255 characters",
			body:       strings.Replace(validBody, "test@example.com", longEmail, 1),
			wantStatus: http.StatusBadRequest,
			wantError:  "email must be at most 255 characters",
		},
		{name: "email already exists", body: validBody, serviceErr: ErrEmailAlreadyExists, wantStatus: http.StatusConflict, wantError: "user email already exists"},
		{name: "unexpected service error", body: validBody, serviceErr: errors.New("database unavailable"), wantStatus: http.StatusInternalServerError, wantError: "internal server error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := mockUserService{createUser: func(context.Context, createUserRequest) (User, error) {
				return User{}, tt.serviceErr
			}}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/register", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			NewHandler(service).CreateUser(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)
			var response struct {
				Error string `json:"error"`
			}
			if assert.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response)) {
				if tt.wantError == "" {
					assert.NotEmpty(t, response.Error)
				} else {
					assert.Equal(t, tt.wantError, response.Error)
				}
			}
		})
	}
}
