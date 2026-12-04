package integration_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func TestCreateUserEndToEnd(t *testing.T) {
	ts, db := setupTestServer(t)
	const (
		name     = "Test User"
		email    = "test@example.com"
		password = "integration-password"
	)

	resp := registerUser(t, ts, name, email, password)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var created struct {
		ID        int64           `json:"id"`
		Name      string          `json:"name"`
		Email     string          `json:"email"`
		CreatedAt time.Time       `json:"created_at"`
		Password  json.RawMessage `json:"password"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))

	require.Positive(t, created.ID)
	require.Equal(t, name, created.Name)
	require.Equal(t, email, created.Email)
	require.False(t, created.CreatedAt.IsZero())
	require.Nil(t, created.Password)

	var storedName, hash string
	var storedAt time.Time
	err := db.QueryRowContext(t.Context(),
		"SELECT name, password, created_at FROM users WHERE id = $1 AND email = $2",
		created.ID, email,
	).Scan(&storedName, &hash, &storedAt)
	require.NoError(t, err)

	require.Equal(t, name, storedName)
	require.True(t, storedAt.Equal(created.CreatedAt))
	require.NoError(t, bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)))
}

func TestCreateUserDuplicateEmail(t *testing.T) {
	ts, db := setupTestServer(t)
	const email = "test@example.com"

	first := registerUser(t, ts, "First User", email, "first-password")
	defer first.Body.Close()
	require.Equal(t, http.StatusCreated, first.StatusCode)

	second := registerUser(t, ts, "Second User", email, "second-password")
	defer second.Body.Close()
	require.Equal(t, http.StatusConflict, second.StatusCode)

	var conflict struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.NewDecoder(second.Body).Decode(&conflict))
	require.Equal(t, "user email already exists", conflict.Error)

	var count int
	err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM users WHERE email = $1", email).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count)
}

func registerUser(t *testing.T, ts *httptest.Server, name, email, password string) *http.Response {
	t.Helper()
	body, err := json.Marshal(map[string]string{"name": name, "email": email, "password": password})
	require.NoError(t, err)

	resp, err := ts.Client().Post(ts.URL+"/api/v1/register", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	return resp
}
