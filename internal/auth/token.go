package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	AccessTokenType  = "access"
	RefreshTokenType = "refresh"

	accessTokenLifetime  = 5 * time.Minute
	refreshTokenLifetime = 7 * 24 * time.Hour
)

type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

type TokenClaims struct {
	jwt.RegisteredClaims
	Type string `json:"type"`
}

type SignedToken struct {
	Raw    string
	Claims TokenClaims
}

func GenerateAccessToken(userID int64) (SignedToken, error) {
	return generateToken(userID, AccessTokenType, accessTokenLifetime)
}

func GenerateRefreshToken(userID int64) (SignedToken, error) {
	return generateToken(userID, RefreshTokenType, refreshTokenLifetime)
}

func generateToken(userID int64, tokenType string, lifetime time.Duration) (SignedToken, error) {
	key, err := signingKey()
	if err != nil {
		return SignedToken{}, err
	}

	claims := TokenClaims{
		Subject:   strconv.FormatInt(userID, 10),
		ID:        rand.Text(),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(lifetime)),
		Type:      tokenType,
	}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	if err != nil {
		return SignedToken{}, err
	}

	return SignedToken{Raw: raw, Claims: claims}, nil
}

// Decode reads unverified claims. Authenticate the token before acting on its ID.
func Decode(raw string) (TokenClaims, error) {
	var claims TokenClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil {
		return TokenClaims{}, err
	}
	return claims, nil
}

// Verify authenticates either token type. Callers can check Type for their operation.
func Verify(raw string) (TokenClaims, error) {
	return verifyToken(raw, jwt.WithExpirationRequired())
}

// VerifyRefreshTokenIgnoringTime authenticates a refresh token and requires an expiration
// claim while skipping time-based checks.
func VerifyRefreshTokenIgnoringTime(raw string) (TokenClaims, error) {
	claims, err := verifyToken(raw, jwt.WithoutClaimsValidation())
	if err != nil {
		return TokenClaims{}, err
	}
	if claims.Type != RefreshTokenType || claims.ExpiresAt == nil {
		return TokenClaims{}, jwt.ErrTokenInvalidClaims
	}
	return claims, nil
}

func verifyToken(raw string, validation jwt.ParserOption) (TokenClaims, error) {
	var claims TokenClaims

	_, err := jwt.ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) {
		return signingKey()
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), validation)
	if err != nil {
		return TokenClaims{}, err
	}

	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || userID <= 0 || claims.ID == "" || (claims.Type != AccessTokenType && claims.Type != RefreshTokenType) {
		return TokenClaims{}, jwt.ErrTokenInvalidClaims
	}

	return claims, nil
}

func signingKey() ([]byte, error) {
	key := os.Getenv("JWT_SECRET")
	if key == "" {
		return nil, errors.New("JWT_SECRET is required")
	}
	return []byte(key), nil
}

func hashToken(raw string) string {
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:])
}
