package auth

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

var errDatabaseUnavailable = errors.New("database unavailable")

type mockAuthRepository struct {
	unavailableMethod string
	users             []testUser
	tokens            []storedRefreshToken
}

type testUser struct {
	id           int64
	email        string
	passwordHash []byte
}

type storedRefreshToken struct {
	id        string
	userID    int64
	hash      string
	expiresAt time.Time
	revoked   bool
}

func (m *mockAuthRepository) Credentials(_ context.Context, email string) (int64, []byte, error) {
	if m.unavailableMethod == "Credentials" {
		return 0, nil, errDatabaseUnavailable
	}
	for _, user := range m.users {
		if user.email == email {
			return user.id, user.passwordHash, nil
		}
	}
	return 0, nil, sql.ErrNoRows
}

func (m *mockAuthRepository) StoreRefreshToken(_ context.Context, userID int64, id, hash string, expiresAt time.Time) error {
	if m.unavailableMethod == "StoreRefreshToken" {
		return errDatabaseUnavailable
	}
	m.tokens = append(m.tokens, storedRefreshToken{id: id, userID: userID, hash: hash, expiresAt: expiresAt})
	return nil
}

func (m *mockAuthRepository) RevokeRefreshToken(_ context.Context, id string) error {
	if m.unavailableMethod == "RevokeRefreshToken" {
		return errDatabaseUnavailable
	}
	for i := range m.tokens {
		if m.tokens[i].id == id {
			m.tokens[i].revoked = true
		}
	}
	return nil
}

func (m *mockAuthRepository) activeToken(id string) *storedRefreshToken {
	for i := range m.tokens {
		token := &m.tokens[i]
		if token.id == id && !token.revoked && token.expiresAt.After(time.Now()) {
			return token
		}
	}
	return nil
}

func (m *mockAuthRepository) FindRefreshTokenByTokenId(_ context.Context, id string) (string, error) {
	if m.unavailableMethod == "FindRefreshTokenByTokenId" {
		return "", errDatabaseUnavailable
	}
	if token := m.activeToken(id); token != nil {
		return token.hash, nil
	}
	return "", ErrRefreshTokenNotFound
}

func (m *mockAuthRepository) RevokeAllRefreshTokensForUser(_ context.Context, userID int64) error {
	if m.unavailableMethod == "RevokeAllRefreshTokensForUser" {
		return errDatabaseUnavailable
	}
	for i := range m.tokens {
		if m.tokens[i].userID == userID {
			m.tokens[i].revoked = true
		}
	}
	return nil
}

func (m *mockAuthRepository) RotateRefreshToken(ctx context.Context, oldID string, userID int64, newID, hash string, expiresAt time.Time) error {
	if m.unavailableMethod == "RotateRefreshToken" {
		return errDatabaseUnavailable
	}
	old := m.activeToken(oldID)
	if old == nil || old.userID != userID {
		return ErrRefreshTokenNotFound
	}
	old.revoked = true
	if err := m.StoreRefreshToken(ctx, userID, newID, hash, expiresAt); err != nil {
		old.revoked = false
		return err
	}
	return nil
}

func TestLoginService(t *testing.T) {
	const secret = "login-service-test-secret-32-bytes"
	t.Setenv("JWT_SECRET", secret)
	const email = "test@example.com"
	const password = "test-password"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)

	ctx := t.Context()
	repo := &mockAuthRepository{users: []testUser{{id: 1, email: email, passwordHash: hash}}}

	start := time.Now()
	pair, err := NewService(repo).Login(ctx, loginRequest{Email: email, Password: password})
	end := time.Now()
	require.NoError(t, err)

	require.NotEmpty(t, pair.RefreshToken)
	token, err := jwt.Parse(pair.AccessToken, func(*jwt.Token) (any, error) {
		return []byte(secret), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	require.NoError(t, err)
	subject, err := token.Claims.GetSubject()
	require.NoError(t, err)
	assert.Equal(t, "1", subject)
	expiration, err := token.Claims.GetExpirationTime()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, expiration.Unix(), start.Add(5*time.Minute).Unix())
	assert.LessOrEqual(t, expiration.Unix(), end.Add(5*time.Minute).Unix())
}

func TestLoginServiceErrors(t *testing.T) {
	t.Setenv("JWT_SECRET", "login-service-test-secret-32-bytes")
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), bcrypt.MinCost)
	require.NoError(t, err)

	tests := []struct {
		name              string
		users             []testUser
		unavailableMethod string
		wantErr           error
	}{
		{name: "unknown email", wantErr: ErrInvalidCredentials},
		{name: "incorrect password", users: []testUser{{id: 1, email: "test@example.com", passwordHash: hash}}, wantErr: ErrInvalidCredentials},
		{name: "repository error", unavailableMethod: "Credentials", wantErr: errDatabaseUnavailable},
		{name: "invalid stored hash", users: []testUser{{id: 1, email: "test@example.com", passwordHash: []byte("invalid")}}, wantErr: bcrypt.ErrHashTooShort},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &mockAuthRepository{users: tt.users, unavailableMethod: tt.unavailableMethod}

			token, err := NewService(repo).Login(t.Context(), loginRequest{Email: "test@example.com", Password: "wrong-password"})
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Empty(t, token)
			assert.Empty(t, repo.tokens)
		})
	}

	t.Run("refresh token storage error", func(t *testing.T) {
		repo := &mockAuthRepository{users: []testUser{{id: 1, email: "test@example.com", passwordHash: hash}}, unavailableMethod: "StoreRefreshToken"}

		tokens, err := NewService(repo).Login(t.Context(), loginRequest{Email: "test@example.com", Password: "correct-password"})
		assert.ErrorIs(t, err, errDatabaseUnavailable)
		assert.Empty(t, tokens)
	})
}

func refreshFixture(t *testing.T) (SignedToken, storedRefreshToken) {
	t.Helper()
	t.Setenv("JWT_SECRET", "refresh-service-test-secret")
	const userID = 42
	token, err := GenerateRefreshToken(userID)
	require.NoError(t, err)
	return token, storedRefreshToken{
		id: token.Claims.ID, userID: userID,
		hash: hashToken(token.Raw), expiresAt: token.Claims.ExpiresAt.Time,
	}
}

func TestLogout(t *testing.T) {
	token, stored := refreshFixture(t)
	access, err := GenerateAccessToken(stored.userID)
	require.NoError(t, err)
	ctx := WithAccessToken(t.Context(), access)
	otherSession := storedRefreshToken{id: "another-session", userID: stored.userID, expiresAt: stored.expiresAt}
	repo := &mockAuthRepository{tokens: []storedRefreshToken{stored, otherSession}}
	service := NewService(repo)

	require.NoError(t, service.Logout(ctx, token.Raw))
	stored.revoked = true
	assert.Equal(t, []storedRefreshToken{stored, otherSession}, repo.tokens)

	require.NoError(t, service.Logout(ctx, token.Raw))
	assert.Equal(t, []storedRefreshToken{stored, otherSession}, repo.tokens)
}

func TestLogoutValidation(t *testing.T) {
	token, stored := refreshFixture(t)
	access, err := GenerateAccessToken(stored.userID)
	require.NoError(t, err)
	otherAccess, err := GenerateAccessToken(stored.userID + 1)
	require.NoError(t, err)
	expired, err := generateToken(stored.userID, RefreshTokenType, -time.Hour)
	require.NoError(t, err)
	badSignature, err := jwt.NewWithClaims(jwt.SigningMethodHS256, token.Claims).SignedString([]byte("other-key"))
	require.NoError(t, err)

	ctx := WithAccessToken(t.Context(), access)
	otherCtx := WithAccessToken(t.Context(), otherAccess)
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		raw     string
		wantErr error
	}{
		{"expired token", ctx, expired.Raw, nil},
		{"expired token from another user", otherCtx, expired.Raw, ErrInvalidRefreshToken},
		{"active token from another user", otherCtx, token.Raw, ErrInvalidRefreshToken},
		{"missing access token in context", t.Context(), token.Raw, ErrInvalidRefreshToken},
		{"access token supplied for logout", ctx, access.Raw, ErrInvalidRefreshToken},
		{"invalid signature", ctx, badSignature, ErrInvalidRefreshToken},
		{"malformed token", ctx, "malformed", ErrInvalidRefreshToken},
		{"empty token", ctx, "", ErrInvalidRefreshToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &mockAuthRepository{tokens: []storedRefreshToken{stored}}
			err := NewService(repo).Logout(tc.ctx, tc.raw)
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, []storedRefreshToken{stored}, repo.tokens)
		})
	}
}

func TestLogoutRevocationError(t *testing.T) {
	token, stored := refreshFixture(t)
	access, err := GenerateAccessToken(stored.userID)
	require.NoError(t, err)
	repo := &mockAuthRepository{unavailableMethod: "RevokeRefreshToken", tokens: []storedRefreshToken{stored}}

	err = NewService(repo).Logout(WithAccessToken(t.Context(), access), token.Raw)
	assert.ErrorIs(t, err, errDatabaseUnavailable)
	assert.Equal(t, []storedRefreshToken{stored}, repo.tokens)
}

func TestRefresh(t *testing.T) {
	token, stored := refreshFixture(t)
	repo := &mockAuthRepository{tokens: []storedRefreshToken{stored}}

	pair, err := NewService(repo).Refresh(t.Context(), token.Raw)

	require.NoError(t, err)

	access, err := Verify(pair.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, AccessTokenType, access.Type)
	assert.Equal(t, token.Claims.Subject, access.Subject)

	refresh, err := Verify(pair.RefreshToken)
	require.NoError(t, err)
	assert.Equal(t, RefreshTokenType, refresh.Type)
	assert.Equal(t, token.Claims.Subject, refresh.Subject)
	assert.NotEqual(t, token.Claims.ID, refresh.ID)

	require.Len(t, repo.tokens, 2)
	assert.True(t, repo.tokens[0].revoked)

	replacement := repo.activeToken(refresh.ID)
	require.NotNil(t, replacement)
	assert.Equal(t, stored.userID, replacement.userID)
	assert.Equal(t, hashToken(pair.RefreshToken), replacement.hash)
	assert.True(t, refresh.ExpiresAt.Time.Equal(replacement.expiresAt))
}

func TestRefreshInvalidToken(t *testing.T) {
	token, _ := refreshFixture(t)
	access, err := GenerateAccessToken(42)
	require.NoError(t, err)
	expired, err := generateToken(42, RefreshTokenType, -time.Hour)
	require.NoError(t, err)
	badSignature, err := jwt.NewWithClaims(jwt.SigningMethodHS256, token.Claims).SignedString([]byte("other-key"))
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"invalid signature", badSignature},
		{"access token", access.Raw},
		{"expired refresh token", expired.Raw},
		{"malformed token", "malformed"},
		{"empty token", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := NewService(&mockAuthRepository{}).Refresh(t.Context(), tc.raw)

			assert.ErrorIs(t, err, ErrInvalidRefreshToken)
			assert.Equal(t, TokenPair{}, pair)
		})
	}
}

func TestRefreshUnexistingToken(t *testing.T) {
	token, stored := refreshFixture(t)

	for _, tc := range []struct {
		name              string
		unavailableMethod string
		wantErr           error
		wantRevoked       bool
	}{
		{"missing token revokes user sessions", "", ErrInvalidRefreshToken, true},
		{"revocation fails", "RevokeAllRefreshTokensForUser", errDatabaseUnavailable, false},
		{"lookup fails", "FindRefreshTokenByTokenId", errDatabaseUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &mockAuthRepository{
				unavailableMethod: tc.unavailableMethod,
				tokens: []storedRefreshToken{
					{id: "another-session", userID: stored.userID, expiresAt: stored.expiresAt},
					{id: "other-user-session", userID: stored.userID + 1, expiresAt: stored.expiresAt},
				},
			}

			pair, err := NewService(repo).Refresh(t.Context(), token.Raw)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, TokenPair{}, pair)
			require.Len(t, repo.tokens, 2)
			assert.Equal(t, tc.wantRevoked, repo.tokens[0].revoked)
			assert.False(t, repo.tokens[1].revoked)
		})
	}
}

func TestRefreshUnmatchingTokensHash(t *testing.T) {
	token, stored := refreshFixture(t)
	stored.hash = hashToken("different token")
	repo := &mockAuthRepository{tokens: []storedRefreshToken{stored}}

	pair, err := NewService(repo).Refresh(t.Context(), token.Raw)

	assert.ErrorIs(t, err, ErrInvalidRefreshToken)
	assert.Equal(t, TokenPair{}, pair)
	assert.Equal(t, []storedRefreshToken{stored}, repo.tokens)
}

func TestRefreshTokenNotFoundWhileRotating(t *testing.T) {
	token, stored := refreshFixture(t)

	for _, tc := range []struct {
		name              string
		wrongOwner        bool
		unavailableMethod string
		wantErr           error
		wantRevoked       bool
	}{
		{"missing token revokes user sessions", true, "", ErrInvalidRefreshToken, true},
		{"revocation fails", true, "RevokeAllRefreshTokensForUser", errDatabaseUnavailable, false},
		{"rotation fails", false, "RotateRefreshToken", errDatabaseUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &mockAuthRepository{
				unavailableMethod: tc.unavailableMethod,
				tokens: []storedRefreshToken{
					stored,
					{id: "another-session", userID: stored.userID, expiresAt: stored.expiresAt},
					{id: "other-user-session", userID: stored.userID + 1, expiresAt: stored.expiresAt},
				},
			}
			if tc.wrongOwner {
				// Lookup matches the token ID. Rotation also requires the signed user ID.
				repo.tokens[0].userID = stored.userID + 1
			}

			pair, err := NewService(repo).Refresh(t.Context(), token.Raw)

			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, TokenPair{}, pair)
			require.Len(t, repo.tokens, 3)
			assert.False(t, repo.tokens[0].revoked)
			assert.Equal(t, tc.wantRevoked, repo.tokens[1].revoked)
			assert.False(t, repo.tokens[2].revoked)
		})
	}
}
