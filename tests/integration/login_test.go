package integration_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestLogin(t *testing.T) {
	ts, _ := setupTestServer(t)
	registered := registerUser(t, ts, "Test User", "login@example.com", "test-password")
	defer registered.Body.Close()
	require.Equal(t, http.StatusCreated, registered.StatusCode)

	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"email":"login@example.com","password":"test-password"}`, 200},
		{`{"email":"login@example.com","password":"wrong"}`, 401},
		{`{"email":"missing@example.com","password":"test-password"}`, 401},
		{`{}`, 400},
		{`{`, 400},
	} {
		resp, err := ts.Client().Post(ts.URL+"/api/v1/login", "application/json", strings.NewReader(tc.body))
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, tc.status, resp.StatusCode)
		if tc.status == 401 {
			var body map[string]string
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			require.Equal(t, "invalid email or password", body["error"])
		}
		if tc.status == 200 {
			var body struct {
				Token   string `json:"access_token"`
				Type    string `json:"token_type"`
				Expires int    `json:"expires_in"`
			}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			require.Equal(t, "Bearer", body.Type)
			require.Equal(t, 86400, body.Expires)
			token, err := jwt.Parse(body.Token, func(*jwt.Token) (any, error) { return []byte(testJWTSecret), nil }, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
			require.NoError(t, err)
			require.Equal(t, "1", token.Claims.(jwt.MapClaims)["user_id"])
			exp, err := token.Claims.GetExpirationTime()
			require.NoError(t, err)
			require.WithinDuration(t, time.Now().Add(24*time.Hour), exp.Time, 5*time.Second)
		}
	}
}
