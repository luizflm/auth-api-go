package integration_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/luizflm/auth-api-go/internal/auth"
	"github.com/stretchr/testify/require"
)

type refreshPair struct {
	Access    string `json:"access_token"`
	Refresh   string `json:"refresh_token"`
	ExpiresIn int64  `json:"expires_in"`
}

func TestRefreshRotatesTokens(t *testing.T) {
	ts, db, session := setupRefreshTest(t)
	pair := rotateRefreshToken(t, ts, session.Refresh)

	require.EqualValues(t, 300, pair.ExpiresIn)

	access, err := auth.Verify(pair.Access)
	require.NoError(t, err)
	require.NotEqual(t, session.Access, pair.Access)
	require.Equal(t, auth.AccessTokenType, access.Type)
	require.Equal(t, session.RefreshClaims.Subject, access.Subject)

	refresh, err := auth.Verify(pair.Refresh)
	require.NoError(t, err)
	require.Equal(t, auth.RefreshTokenType, refresh.Type)
	require.Equal(t, session.RefreshClaims.Subject, refresh.Subject)
	require.NotEqual(t, session.RefreshClaims.ID, refresh.ID)
	require.NotNil(t, refreshTokenRevokedAt(t, db, session.RefreshClaims.ID))
	require.Nil(t, refreshTokenRevokedAt(t, db, refresh.ID))
}

func TestRefreshRejectsInvalidRequestBody(t *testing.T) {
	ts, _ := setupTestServer(t)
	for _, tc := range []struct{ name, body string }{
		{"malformed JSON", "{"},
		{"missing token", "{}"},
		{"empty token", refreshRequestBody("")},
		{"wrong token type", `{"refresh_token":42}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postRefresh(t, ts, tc.body, http.StatusBadRequest)
		})
	}
}

func TestRefreshRejectsInvalidTokens(t *testing.T) {
	ts, db, session := setupRefreshTest(t)
	expired := registerExpiredRefreshToken(t, db, session.RefreshClaims)
	for _, tc := range []struct{ name, token string }{
		{"malformed token", "malformed"},
		{"access token", session.Access},
		{"expired token", expired},
		{"wrong signature", signRefreshToken(t, session.RefreshClaims, "unrelated-test-key")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postRefresh(t, ts, refreshRequestBody(tc.token), http.StatusUnauthorized)
			require.Nil(t, refreshTokenRevokedAt(t, db, session.RefreshClaims.ID))
		})
	}
}

func TestRefreshRejectsUnregisteredTokenAndRevokesSession(t *testing.T) {
	ts, db, session := setupRefreshTest(t)
	unregistered, err := auth.GenerateRefreshToken(1)
	require.NoError(t, err)

	postRefresh(t, ts, refreshRequestBody(unregistered.Raw), http.StatusUnauthorized)
	require.NotNil(t, refreshTokenRevokedAt(t, db, session.RefreshClaims.ID))
}

func TestRefreshReplayRevokesActiveSessions(t *testing.T) {
	ts, db, session := setupRefreshTest(t)
	other := loginForRefresh(t, ts)
	pair := rotateRefreshToken(t, ts, session.Refresh)
	refresh, err := auth.Verify(pair.Refresh)
	require.NoError(t, err)
	require.Nil(t, refreshTokenRevokedAt(t, db, refresh.ID))
	require.Nil(t, refreshTokenRevokedAt(t, db, other.RefreshClaims.ID))

	postRefresh(t, ts, refreshRequestBody(session.Refresh), http.StatusUnauthorized)
	require.NotNil(t, refreshTokenRevokedAt(t, db, refresh.ID))
	require.NotNil(t, refreshTokenRevokedAt(t, db, other.RefreshClaims.ID))
	postRefresh(t, ts, refreshRequestBody(pair.Refresh), http.StatusUnauthorized)
}

type refreshSession struct {
	refreshPair
	RefreshClaims auth.TokenClaims
}

func setupRefreshTest(t *testing.T) (*httptest.Server, *sql.DB, refreshSession) {
	t.Helper()
	ts, db := setupTestServer(t)
	resp := registerUser(t, ts, "Refresh User", "refresh@example.com", "test-password")
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	return ts, db, loginForRefresh(t, ts)
}

func loginForRefresh(t *testing.T, ts *httptest.Server) refreshSession {
	t.Helper()
	resp, err := ts.Client().Post(ts.URL+"/api/v1/login", "application/json",
		strings.NewReader(`{"email":"refresh@example.com","password":"test-password"}`))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var pair refreshPair
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&pair))
	claims, err := auth.Verify(pair.Refresh)
	require.NoError(t, err)
	return refreshSession{refreshPair: pair, RefreshClaims: claims}
}

func rotateRefreshToken(t *testing.T, ts *httptest.Server, token string) refreshPair {
	t.Helper()
	resp := postRefresh(t, ts, refreshRequestBody(token), http.StatusOK)
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	var pair refreshPair
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&pair))
	return pair
}

func postRefresh(t *testing.T, ts *httptest.Server, body string, wantStatus int) *http.Response {
	t.Helper()
	resp, err := ts.Client().Post(ts.URL+"/api/v1/refresh", "application/json", strings.NewReader(body))
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	require.Equal(t, wantStatus, resp.StatusCode)
	return resp
}

func refreshRequestBody(token string) string {
	return fmt.Sprintf(`{"refresh_token":%q}`, token)
}

func signRefreshToken(t *testing.T, claims auth.TokenClaims, key string) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(key))
	require.NoError(t, err)
	return token
}

func registerExpiredRefreshToken(t *testing.T, db *sql.DB, claims auth.TokenClaims) string {
	t.Helper()
	claims.ID = "expired-refresh-id"
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	token := signRefreshToken(t, claims, testJWTSecret)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	err := auth.NewRepository(db).StoreRefreshToken(t.Context(), 1, claims.ID, hash, claims.ExpiresAt.Time)
	require.NoError(t, err)
	return token
}

func refreshTokenRevokedAt(t *testing.T, db *sql.DB, tokenID string) *time.Time {
	t.Helper()
	var revokedAt *time.Time
	err := db.QueryRowContext(t.Context(), "SELECT revoked_at FROM refresh_tokens WHERE token_id = $1", tokenID).Scan(&revokedAt)
	require.NoError(t, err)
	return revokedAt
}
