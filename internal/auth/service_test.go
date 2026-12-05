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

type mockCredentialsRepository func(context.Context, string) (int64, []byte, error)

func (lookup mockCredentialsRepository) Credentials(ctx context.Context, email string) (int64, []byte, error) {
	return lookup(ctx, email)
}

func TestLoginService(t *testing.T) {
	const secret = "login-service-test-secret-32-bytes"
	const email = "test@example.com"
	const password = "test-password"
	t.Setenv("JWT_SECRET", secret)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)

	ctx := t.Context()
	repo := mockCredentialsRepository(func(gotCtx context.Context, gotEmail string) (int64, []byte, error) {
		return 1, hash, nil
	})

	start := time.Now()
	raw, err := NewService(repo).Login(ctx, email, password)
	end := time.Now()
	require.NoError(t, err)

	token, err := jwt.Parse(raw, func(*jwt.Token) (any, error) {
		return []byte(secret), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	require.NoError(t, err)
	assert.Equal(t, "1", token.Claims.(jwt.MapClaims)["user_id"])
	expiration, err := token.Claims.GetExpirationTime()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, expiration.Unix(), start.Add(24*time.Hour).Unix())
	assert.LessOrEqual(t, expiration.Unix(), end.Add(24*time.Hour).Unix())
}

func TestLoginServiceErrors(t *testing.T) {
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
			repo := mockCredentialsRepository(func(context.Context, string) (int64, []byte, error) {
				return 0, tt.hash, tt.repoErr
			})
			token, err := NewService(repo).Login(t.Context(), "test@example.com", "wrong-password")
			assert.ErrorIs(t, err, tt.wantErr)
			assert.Empty(t, token)
		})
	}
}
