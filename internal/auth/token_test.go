package auth_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/luizflm/auth-api-go/internal/auth"
	"github.com/stretchr/testify/require"
)

const signingKey = "token-unit-test-signing-key"

func TestGenerateTokens(t *testing.T) {
	for _, tc := range []struct {
		name     string
		generate func(int64) (auth.SignedToken, error)
		kind     string
		lifetime time.Duration
	}{
		{"access", auth.GenerateAccessToken, "access", 5 * time.Minute},
		{"refresh", auth.GenerateRefreshToken, "refresh", 7 * 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("JWT_SECRET", signingKey)
			start := time.Now()
			token, err := tc.generate(42)
			require.NoError(t, err)
			end := time.Now()

			require.Equal(t, "42", token.Claims.Subject)
			require.Equal(t, tc.kind, token.Claims.Type)
			require.NotEmpty(t, token.Claims.ID)
			require.NotNil(t, token.Claims.ExpiresAt)
			require.GreaterOrEqual(t, token.Claims.ExpiresAt.Unix(), start.Add(tc.lifetime).Unix())
			require.LessOrEqual(t, token.Claims.ExpiresAt.Unix(), end.Add(tc.lifetime).Unix())

			var signed auth.TokenClaims
			_, err = jwt.ParseWithClaims(token.Raw, &signed, func(*jwt.Token) (any, error) {
				return []byte(signingKey), nil
			}, jwt.WithValidMethods([]string{"HS256"}))
			require.NoError(t, err)
			require.Equal(t, token.Claims, signed)

			second, err := tc.generate(42)
			require.NoError(t, err)
			require.NotEqual(t, token.Claims.ID, second.Claims.ID)
		})
		t.Run(tc.name+"/missing_key", func(t *testing.T) {
			t.Setenv("JWT_SECRET", "")
			token, err := tc.generate(42)
			require.EqualError(t, err, "JWT_SECRET is required")
			require.Equal(t, auth.SignedToken{}, token)
		})
	}
}

func signClaims(t *testing.T, claims jwt.MapClaims, method jwt.SigningMethod, key string) string {
	t.Helper()
	raw, err := jwt.NewWithClaims(method, claims).SignedString([]byte(key))
	require.NoError(t, err)
	return raw
}

func TestDecode(t *testing.T) {
	t.Setenv("JWT_SECRET", "")
	const expiry int64 = 1700000000
	claims := jwt.MapClaims{"sub": "42", "jti": "test-id", "type": "refresh", "exp": expiry}
	raw := signClaims(t, claims, jwt.SigningMethodHS256, "untrusted-key")
	for _, tc := range []struct {
		name string
		raw  string
		want auth.TokenClaims
		err  error
	}{
		{"reads claims without verifying signature or expiry", raw, auth.TokenClaims{
			Subject:   "42",
			ID:        "test-id",
			ExpiresAt: jwt.NewNumericDate(time.Unix(expiry, 0)),
			Type:      "refresh",
		}, nil},
		{"malformed", "malformed", auth.TokenClaims{}, jwt.ErrTokenMalformed},
		{"empty", "", auth.TokenClaims{}, jwt.ErrTokenMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := auth.Decode(tc.raw)
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestVerify(t *testing.T) {
	t.Setenv("JWT_SECRET", signingKey)
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	for _, tc := range []struct {
		name    string
		subject string
		id      string
		kind    string
		expiry  int64
		method  jwt.SigningMethod
		key     string
		wantErr error
	}{
		{"access", "42", "access-id", "access", future, jwt.SigningMethodHS256, signingKey, nil},
		{"refresh", "42", "refresh-id", "refresh", future, jwt.SigningMethodHS256, signingKey, nil},
		{"expired", "42", "id", "access", past, jwt.SigningMethodHS256, signingKey, jwt.ErrTokenExpired},
		{"missing expiry", "42", "id", "refresh", 0, jwt.SigningMethodHS256, signingKey, jwt.ErrTokenRequiredClaimMissing},
		{"wrong signature", "42", "id", "access", future, jwt.SigningMethodHS256, "other-key", jwt.ErrTokenSignatureInvalid},
		{"unexpected algorithm", "42", "id", "access", future, jwt.SigningMethodHS384, signingKey, jwt.ErrTokenSignatureInvalid},
		{"nonnumeric subject", "abc", "id", "access", future, jwt.SigningMethodHS256, signingKey, jwt.ErrTokenInvalidClaims},
		{"zero user ID", "0", "id", "access", future, jwt.SigningMethodHS256, signingKey, jwt.ErrTokenInvalidClaims},
		{"missing token ID", "42", "", "refresh", future, jwt.SigningMethodHS256, signingKey, jwt.ErrTokenInvalidClaims},
		{"unknown type", "42", "id", "unknown", future, jwt.SigningMethodHS256, signingKey, jwt.ErrTokenInvalidClaims},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := jwt.MapClaims{"sub": tc.subject, "type": tc.kind}
			if tc.id != "" {
				payload["jti"] = tc.id
			}
			if tc.expiry != 0 {
				payload["exp"] = tc.expiry
			}
			raw := signClaims(t, payload, tc.method, tc.key)
			got, err := auth.Verify(raw)
			require.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr != nil {
				require.Equal(t, auth.TokenClaims{}, got)
				return
			}
			require.Equal(t, tc.subject, got.Subject)
			require.Equal(t, tc.id, got.ID)
			require.Equal(t, tc.kind, got.Type)
			require.NotNil(t, got.ExpiresAt)
			require.Equal(t, tc.expiry, got.ExpiresAt.Unix())
		})
	}

	t.Run("malformed", func(t *testing.T) {
		got, err := auth.Verify("malformed")
		require.ErrorIs(t, err, jwt.ErrTokenMalformed)
		require.Equal(t, auth.TokenClaims{}, got)
	})
	t.Run("missing signing key", func(t *testing.T) {
		t.Setenv("JWT_SECRET", "")
		raw := signClaims(t, jwt.MapClaims{"sub": "42", "jti": "id", "type": "access", "exp": future}, jwt.SigningMethodHS256, signingKey)
		got, err := auth.Verify(raw)
		require.ErrorContains(t, err, "JWT_SECRET is required")
		require.Equal(t, auth.TokenClaims{}, got)
	})
}

func TestVerifyRefreshTokenIgnoringTime(t *testing.T) {
	t.Setenv("JWT_SECRET", signingKey)
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	for _, tc := range []struct {
		name      string
		kind      string
		expiry    int64
		notBefore int64
		key       string
		wantErr   error
	}{
		{"active refresh", "refresh", future, 0, signingKey, nil},
		{"expired refresh", "refresh", past, 0, signingKey, nil},
		{"future not-before", "refresh", future + 60, future, signingKey, nil},
		{"missing expiry", "refresh", 0, 0, signingKey, jwt.ErrTokenInvalidClaims},
		{"access token", "access", future, 0, signingKey, jwt.ErrTokenInvalidClaims},
		{"wrong signature", "refresh", past, 0, "other-key", jwt.ErrTokenSignatureInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := jwt.MapClaims{"sub": "42", "jti": "test-id", "type": tc.kind}
			if tc.expiry != 0 {
				payload["exp"] = tc.expiry
			}
			if tc.notBefore != 0 {
				payload["nbf"] = tc.notBefore
			}
			raw := signClaims(t, payload, jwt.SigningMethodHS256, tc.key)
			got, err := auth.VerifyRefreshTokenIgnoringTime(raw)
			require.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr != nil {
				require.Equal(t, auth.TokenClaims{}, got)
				return
			}
			want := auth.TokenClaims{
				Subject: "42", ID: "test-id", Type: "refresh",
				ExpiresAt: jwt.NewNumericDate(time.Unix(tc.expiry, 0)),
			}
			if tc.notBefore != 0 {
				want.NotBefore = jwt.NewNumericDate(time.Unix(tc.notBefore, 0))
			}
			require.Equal(t, want, got)
		})
	}
}
