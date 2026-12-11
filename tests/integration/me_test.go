package integration_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMe(t *testing.T) {
	ts, db := setupTestServer(t)

	other := registerUser(t, ts, "Other User", "other@example.com", "test-password")
	defer other.Body.Close()
	require.Equal(t, http.StatusCreated, other.StatusCode)

	registered := registerUser(t, ts, "Current User", "me@example.com", "test-password")
	defer registered.Body.Close()
	require.Equal(t, http.StatusCreated, registered.StatusCode)
	expected, err := io.ReadAll(registered.Body)
	require.NoError(t, err)

	login, err := ts.Client().Post(ts.URL+"/api/v1/login", "application/json", strings.NewReader(`{"email":"me@example.com","password":"test-password"}`))
	require.NoError(t, err)
	defer login.Body.Close()
	require.Equal(t, http.StatusOK, login.StatusCode)
	var tokens struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	require.NoError(t, json.NewDecoder(login.Body).Decode(&tokens))
	require.NotEmpty(t, tokens.Access)
	require.NotEmpty(t, tokens.Refresh)

	for _, tc := range []struct {
		name, token string
		status      int
	}{
		{"current user", tokens.Access, http.StatusOK},
		{"missing token", "", http.StatusUnauthorized},
		{"invalid token", "malformed", http.StatusUnauthorized},
		{"refresh token", tokens.Refresh, http.StatusUnauthorized},
		{"deleted user", tokens.Access, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.status == http.StatusNotFound {
				_, err := db.ExecContext(t.Context(), "DELETE FROM users WHERE email = $1", "me@example.com")
				require.NoError(t, err)
			}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/me", nil)
			require.NoError(t, err)

			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}

			resp, err := ts.Client().Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()

			require.Equal(t, tc.status, resp.StatusCode)
			if tc.status == http.StatusOK {
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.JSONEq(t, string(expected), string(body))
			}
		})
	}
}
