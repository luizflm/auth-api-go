package integration_test

import (
	"database/sql"
	"encoding/json"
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
	postLogout(t, ts, session.Access, session.Refresh, http.StatusNoContent)
	require.NotNil(t, revokedAt(t, db, session.RefreshClaims.ID))
}

func TestLogoutRevokesOnlyTheRequestedSession(t *testing.T) {
	ts, db, current := setupLogoutTest(t)
	otherSession := loginForLogout(t, ts)

	postLogout(t, ts, current.Access, otherSession.Refresh, http.StatusNoContent)
	require.NotNil(t, revokedAt(t, db, otherSession.RefreshClaims.ID))
	require.Nil(t, revokedAt(t, db, current.RefreshClaims.ID))
}

func TestLogoutPreservesFirstRevocationTime(t *testing.T) {
	ts, db, session := setupLogoutTest(t)

	postLogout(t, ts, session.Access, session.Refresh, http.StatusNoContent)
	firstRevocation := revokedAt(t, db, session.RefreshClaims.ID)
	require.NotNil(t, firstRevocation)

	postLogout(t, ts, session.Access, session.Refresh, http.StatusNoContent)
	require.Equal(t, firstRevocation, revokedAt(t, db, session.RefreshClaims.ID))
}

func TestLogoutExpiredRefreshToken(t *testing.T) {
	ts, db, session := setupLogoutTest(t)
	expired := storeExpiredRefreshToken(t, db, session.RefreshClaims)

	postLogout(t, ts, session.Access, expired.Raw, http.StatusNoContent)
	require.Nil(t, revokedAt(t, db, expired.Claims.ID))
}

func TestLogoutUnregisteredRefreshToken(t *testing.T) {
	ts, _, session := setupLogoutTest(t)
	unregistered, err := auth.GenerateRefreshToken(1)
	require.NoError(t, err)
	postLogout(t, ts, session.Access, unregistered.Raw, http.StatusNoContent)
}

func TestLogoutRejectedRequests(t *testing.T) {
	ts, db, session := setupLogoutTest(t)

	expiredAccess, err := auth.Verify(session.Access)
	require.NoError(t, err)
	expiredAccess.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	missingID := session.RefreshClaims
	missingID.ID = ""

	for _, tc := range []struct {
		name   string
		access string
		token  string
		status int
	}{
		{"missing bearer token", "", session.Refresh, http.StatusUnauthorized},
		{"expired bearer token", signToken(t, expiredAccess, testJWTSecret), session.Refresh, http.StatusUnauthorized},
		{"missing refresh token", session.Access, "", http.StatusUnauthorized},
		{"malformed refresh token", session.Access, "malformed", http.StatusBadRequest},
		{"access token in cookie", session.Access, session.Access, http.StatusBadRequest},
		{"missing token ID", session.Access, signToken(t, missingID, testJWTSecret), http.StatusBadRequest},
		{"wrong signature", session.Access, signToken(t, session.RefreshClaims, "unrelated-test-key"), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postLogout(t, ts, tc.access, tc.token, tc.status)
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
			postLogout(t, ts, otherUser.Raw, tc.refresh, http.StatusBadRequest)
			require.Nil(t, revokedAt(t, db, tc.tokenID))
		})
	}
}

type logoutSession struct {
	Access        string           `json:"access_token"`
	Refresh       string           `json:"-"`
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
	session.Refresh = refreshCookieValue(t, resp)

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

func postLogout(t *testing.T, ts *httptest.Server, access, token string, wantStatus int) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/api/v1/logout", nil)
	require.NoError(t, err)
	if token != "" {
		req.AddCookie(&http.Cookie{Name: "refresh_token", Value: token})
	}
	if access != "" {
		req.Header.Set("Authorization", "Bearer "+access)
	}
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, wantStatus, resp.StatusCode)
	if wantStatus == http.StatusNoContent {
		require.Len(t, resp.Cookies(), 1)
		require.Equal(t, "refresh_token", resp.Cookies()[0].Name)
		require.Equal(t, -1, resp.Cookies()[0].MaxAge)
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
