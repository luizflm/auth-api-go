package integration_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/luizflm/auth-api-go/internal/auth"
	"github.com/stretchr/testify/require"
)

func TestLogout(t *testing.T) {
	ts, db, session := setupLogoutTest(t)
	postLogout(t, ts, session.Access, logoutBody(session.Refresh), http.StatusNoContent)
	require.NotNil(t, revokedAt(t, db, session.RefreshClaims.ID))
}

func TestLogoutRevokesOnlyTheRequestedSession(t *testing.T) {
	ts, db, current := setupLogoutTest(t)
	otherSession := loginForLogout(t, ts)

	postLogout(t, ts, current.Access, logoutBody(otherSession.Refresh), http.StatusNoContent)
	require.NotNil(t, revokedAt(t, db, otherSession.RefreshClaims.ID))
	require.Nil(t, revokedAt(t, db, current.RefreshClaims.ID))
}

func TestLogoutPreservesFirstRevocationTime(t *testing.T) {
	ts, db, session := setupLogoutTest(t)
	body := logoutBody(session.Refresh)
	postLogout(t, ts, session.Access, body, http.StatusNoContent)
	firstRevocation := revokedAt(t, db, session.RefreshClaims.ID)
	require.NotNil(t, firstRevocation)

	postLogout(t, ts, session.Access, body, http.StatusNoContent)
	require.Equal(t, firstRevocation, revokedAt(t, db, session.RefreshClaims.ID))
}

func TestLogoutExpiredRefreshToken(t *testing.T) {
	ts, db, session := setupLogoutTest(t)
	expired := storeExpiredRefreshToken(t, db, session.RefreshClaims)

	postLogout(t, ts, session.Access, logoutBody(expired.Raw), http.StatusNoContent)
	require.Nil(t, revokedAt(t, db, expired.Claims.ID))
}

func TestLogoutUnregisteredRefreshToken(t *testing.T) {
	ts, _, session := setupLogoutTest(t)
	unregistered, err := auth.GenerateRefreshToken(1)
	require.NoError(t, err)
	postLogout(t, ts, session.Access, logoutBody(unregistered.Raw), http.StatusNoContent)
}

func TestLogoutRejectedRequests(t *testing.T) {
	ts, db, session := setupLogoutTest(t)
	body := logoutBody(session.Refresh)
	expiredAccess, err := auth.Verify(session.Access)
	require.NoError(t, err)
	expiredAccess.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	missingID := session.RefreshClaims
	missingID.ID = ""

	for _, tc := range []struct {
		name   string
		access string
		body   string
		status int
	}{
		{"missing bearer token", "", body, http.StatusUnauthorized},
		{"expired bearer token", signToken(t, expiredAccess, testJWTSecret), body, http.StatusUnauthorized},
		{"invalid JSON", session.Access, "{", http.StatusBadRequest},
		{"missing refresh token", session.Access, "{}", http.StatusBadRequest},
		{"malformed refresh token", session.Access, logoutBody("malformed"), http.StatusBadRequest},
		{"access token in body", session.Access, logoutBody(session.Access), http.StatusBadRequest},
		{"missing token ID", session.Access, logoutBody(signToken(t, missingID, testJWTSecret)), http.StatusBadRequest},
		{"wrong signature", session.Access, logoutBody(signToken(t, session.RefreshClaims, "unrelated-test-key")), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postLogout(t, ts, tc.access, tc.body, tc.status)
			require.Nil(t, revokedAt(t, db, session.RefreshClaims.ID))
		})
	}
}

func TestLogoutRejectsRefreshTokenFromAnotherUser(t *testing.T) {
	ts, db, session := setupLogoutTest(t)
	expired := storeExpiredRefreshToken(t, db, session.RefreshClaims)
	otherUser, err := auth.GenerateAccessToken(2)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		refresh string
		tokenID string
	}{
		{"active", session.Refresh, session.RefreshClaims.ID},
		{"expired", expired.Raw, expired.Claims.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postLogout(t, ts, otherUser.Raw, logoutBody(tc.refresh), http.StatusBadRequest)
			require.Nil(t, revokedAt(t, db, tc.tokenID))
		})
	}
}

type logoutSession struct {
	Access        string           `json:"access_token"`
	Refresh       string           `json:"refresh_token"`
	RefreshClaims auth.TokenClaims `json:"-"`
}

func setupLogoutTest(t *testing.T) (*httptest.Server, *sql.DB, logoutSession) {
	t.Helper()
	ts, db := setupTestServer(t)
	registered := registerUser(t, ts, "Test User", "logout@example.com", "test-password")
	defer registered.Body.Close()
	require.Equal(t, http.StatusCreated, registered.StatusCode)
	return ts, db, loginForLogout(t, ts)
}

func loginForLogout(t *testing.T, ts *httptest.Server) logoutSession {
	t.Helper()

	resp, err := ts.Client().Post(ts.URL+"/api/v1/login", "application/json",
		strings.NewReader(`{"email":"logout@example.com","password":"test-password"}`))
	require.NoError(t, err)
	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var session logoutSession
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&session))

	session.RefreshClaims, err = auth.Verify(session.Refresh)
	require.NoError(t, err)
	return session
}

func storeExpiredRefreshToken(t *testing.T, db *sql.DB, claims auth.TokenClaims) auth.SignedToken {
	t.Helper()
	claims.ID = "expired-refresh-id"
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	raw := signToken(t, claims, testJWTSecret)
	err := auth.NewRepository(db).StoreRefreshToken(t.Context(), 1, claims.ID, "unrelated-stored-hash", claims.ExpiresAt.Time)
	require.NoError(t, err)
	return auth.SignedToken{Raw: raw, Claims: claims}
}

func signToken(t *testing.T, claims auth.TokenClaims, key string) string {
	t.Helper()
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(key))
	require.NoError(t, err)
	return raw
}

func logoutBody(token string) string {
	return fmt.Sprintf(`{"refresh_token":%q}`, token)
}

func postLogout(t *testing.T, ts *httptest.Server, access, body string, wantStatus int) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/api/v1/logout", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, wantStatus, resp.StatusCode)
	if wantStatus == http.StatusNoContent {
		content, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Empty(t, content)
	}
}

func revokedAt(t *testing.T, db *sql.DB, tokenID string) *time.Time {
	t.Helper()
	var revoked *time.Time
	err := db.QueryRowContext(t.Context(), "SELECT revoked_at FROM refresh_tokens WHERE token_id = $1", tokenID).Scan(&revoked)
	require.NoError(t, err)
	return revoked
}
