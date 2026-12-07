package auth_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/luizflm/auth-api-go/internal/auth"
	"github.com/stretchr/testify/require"
)

func TestGenerateTokens(t *testing.T) {
	t.Setenv("JWT_SECRET", "token-generation-test-signing-key")
	seen := make(map[string]bool)
	for _, tc := range []struct {
		kind     string
		generate func(int64) (auth.SignedToken, error)
		lifetime time.Duration
	}{
		{"access", auth.GenerateAccessToken, 5 * time.Minute},
		{"refresh", auth.GenerateRefreshToken, 7 * 24 * time.Hour},
	} {
		for range 2 {
			token, err := tc.generate(42)
			require.NoError(t, err)
			claims, err := auth.Verify(token.Raw)
			require.NoError(t, err)
			require.Equal(t, "42", claims.Subject)
			require.Equal(t, tc.kind, claims.Type)
			require.NotEmpty(t, claims.ID)
			require.False(t, seen[claims.ID])
			seen[claims.ID] = true
			require.Equal(t, token.Claims.ID, claims.ID)
			require.WithinDuration(t, time.Now().Add(tc.lifetime), claims.ExpiresAt.Time, 2*time.Second)
		}
	}
}

func TestDecodeAndVerify(t *testing.T) {
	const secret = "token-verification-test-signing-key"
	t.Setenv("JWT_SECRET", secret)
	for _, tc := range []struct {
		name   string
		method jwt.SigningMethod
		key    string
		expiry *jwt.NumericDate
	}{
		{"expired", jwt.SigningMethodHS256, secret, jwt.NewNumericDate(time.Now().Add(-time.Hour))},
		{"missing expiry", jwt.SigningMethodHS256, secret, nil},
		{"wrong signature", jwt.SigningMethodHS256, "other-signing-key", jwt.NewNumericDate(time.Now().Add(time.Hour))},
		{"unexpected algorithm", jwt.SigningMethodHS384, secret, jwt.NewNumericDate(time.Now().Add(time.Hour))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := jwt.MapClaims{"sub": "42", "jti": "test-token-id", "type": "refresh"}
			if tc.expiry != nil {
				original["exp"] = tc.expiry.Unix()
			}
			raw, err := jwt.NewWithClaims(tc.method, original).SignedString([]byte(tc.key))
			require.NoError(t, err)
			claims, err := auth.Decode(raw)
			require.NoError(t, err)
			require.Equal(t, "test-token-id", claims.ID)
			claims, err = auth.Verify(raw)
			require.Error(t, err)
			require.Empty(t, claims)
		})
	}
	_, err := auth.Decode("malformed")
	require.Error(t, err)
	_, err = auth.Verify("malformed")
	require.Error(t, err)
}

func TestTokenMissingSigningKey(t *testing.T) {
	t.Setenv("JWT_SECRET", "token-verification-test-signing-key")
	issued, err := auth.GenerateAccessToken(42)
	require.NoError(t, err)

	t.Setenv("JWT_SECRET", "")
	token, err := auth.GenerateRefreshToken(42)
	require.EqualError(t, err, "JWT_SECRET is required")
	require.Empty(t, token)
	claims, err := auth.Verify(issued.Raw)
	require.ErrorContains(t, err, "JWT_SECRET is required")
	require.Empty(t, claims)
}

func TestTokenSigningFailure(t *testing.T) {
	t.Setenv("JWT_SECRET", "token-generation-test-signing-key")
	// Simulate an unavailable hash in this sequential test and restore the signer.
	original := jwt.SigningMethodHS256
	t.Cleanup(func() { jwt.SigningMethodHS256 = original })
	jwt.SigningMethodHS256 = &jwt.SigningMethodHMAC{Name: original.Name}

	token, err := auth.GenerateAccessToken(42)
	require.ErrorIs(t, err, jwt.ErrHashUnavailable)
	require.Empty(t, token)
}

func TestTokenInvalidClaims(t *testing.T) {
	const secret = "token-verification-test-signing-key"
	t.Setenv("JWT_SECRET", secret)
	for _, tc := range []struct{ name, subject, id, kind string }{
		{"nonnumeric subject", "abc", "test-id", "access"},
		{"zero user ID", "0", "test-id", "access"},
		{"missing token ID", "42", "", "refresh"},
		{"unknown token type", "42", "test-id", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := jwt.MapClaims{"sub": tc.subject, "jti": tc.id, "type": tc.kind, "exp": time.Now().Add(time.Hour).Unix()}
			raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, payload).SignedString([]byte(secret))
			require.NoError(t, err)
			claims, err := auth.Verify(raw)
			require.ErrorIs(t, err, jwt.ErrTokenInvalidClaims)
			require.Empty(t, claims)
		})
	}
}
