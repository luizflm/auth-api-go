package integration_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestLogin(t *testing.T) {
	ts, db := setupTestServer(t)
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

			// The response tells the client to use bearer authentication and gives the access token's lifetime in seconds.
			require.Equal(t, "Bearer", body.Type)
			require.Equal(t, 300, body.Expires)

			// The signed refresh token identifies the registered user and carries its own token ID.
			refreshToken := refreshCookieValue(t, resp)
			signingKey := func(*jwt.Token) (any, error) { return []byte(testJWTSecret), nil }
			refresh, err := jwt.Parse(refreshToken, signingKey, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
			require.NoError(t, err)
			refreshClaims := refresh.Claims.(jwt.MapClaims)
			require.Equal(t, "refresh", refreshClaims["type"])
			require.Equal(t, "1", refreshClaims["sub"])
			require.NotEmpty(t, refreshClaims["jti"])
			refreshExpiry, err := refreshClaims.GetExpirationTime()
			require.NoError(t, err)

			// The issued token's hash must match an active database row with the same seven-day expiry as the JWT.
			hash := sha256.Sum256([]byte(refreshToken))
			var expiresAt time.Time
			err = db.QueryRowContext(t.Context(),
				"SELECT expires_at FROM refresh_tokens WHERE token_id = $1 AND user_id = 1 AND token_hash = $2 AND revoked_at IS NULL",
				refreshClaims["jti"], hex.EncodeToString(hash[:])).Scan(&expiresAt)
			require.NoError(t, err)
			require.True(t, expiresAt.Equal(refreshExpiry.Time))
			require.WithinDuration(t, time.Now().Add(7*24*time.Hour), expiresAt, 5*time.Second)

			// The signed access token belongs to the same user and expires in five minutes, as advertised.
			token, err := jwt.Parse(body.Token, signingKey, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
			require.NoError(t, err)
			require.Equal(t, "access", token.Claims.(jwt.MapClaims)["type"])
			require.Equal(t, "1", token.Claims.(jwt.MapClaims)["sub"])
			exp, err := token.Claims.GetExpirationTime()
			require.NoError(t, err)
			require.WithinDuration(t, time.Now().Add(5*time.Minute), exp.Time, 5*time.Second)
		}
	}
}

func refreshCookieValue(t *testing.T, resp *http.Response) string {
	t.Helper()
	cookies := resp.Cookies()
	require.Len(t, cookies, 1)
	require.Equal(t, "refresh_token", cookies[0].Name)
	require.True(t, cookies[0].HttpOnly)
	require.NotEmpty(t, cookies[0].Value)
	return cookies[0].Value
}
