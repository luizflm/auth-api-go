package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

type mockLoginRepository struct {
	passwordHash []byte
	lookupErr    error
	storeErr     error
	stored       bool
}

func (r *mockLoginRepository) Credentials(context.Context, string) (int64, []byte, error) {
	return 1, r.passwordHash, r.lookupErr
}

func (r *mockLoginRepository) StoreRefreshToken(context.Context, int64, string, string, time.Time) error {
	r.stored = true
	return r.storeErr
}

func (*mockLoginRepository) RevokeRefreshToken(context.Context, string) error {
	panic("unexpected RevokeRefreshToken call during login")
}

func TestLoginService(t *testing.T) {
	const secret = "login-service-test-secret-32-bytes"
	t.Setenv("JWT_SECRET", secret)
	const email = "test@example.com"
	const password = "test-password"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)

	ctx := t.Context()
	repo := &mockLoginRepository{passwordHash: hash}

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
	dbErr := errors.New("database unavailable")

	tests := []struct {
		name    string
		hash    []byte
		repoErr error
		wantErr error
	}{
		{name: "unknown email", repoErr: fmt.Errorf("lookup: %w", sql.ErrNoRows), wantErr: ErrInvalidCredentials},
		{name: "incorrect password", hash: hash, wantErr: ErrInvalidCredentials},
		{name: "repository error", repoErr: dbErr, wantErr: dbErr},
		{name: "invalid stored hash", hash: []byte("invalid"), wantErr: bcrypt.ErrHashTooShort},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &mockLoginRepository{passwordHash: tt.hash, lookupErr: tt.repoErr}
			token, err := NewService(repo).Login(t.Context(), loginRequest{Email: "test@example.com", Password: "wrong-password"})
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Empty(t, token)
			assert.False(t, repo.stored)
		})
	}

	t.Run("refresh token storage error", func(t *testing.T) {
		repo := &mockLoginRepository{passwordHash: hash, storeErr: dbErr}
		tokens, err := NewService(repo).Login(t.Context(), loginRequest{Email: "test@example.com", Password: "correct-password"})
		assert.ErrorIs(t, err, dbErr)
		assert.Empty(t, tokens)
	})
}
