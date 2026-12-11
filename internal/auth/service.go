package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type authService interface {
	Login(context.Context, loginRequest) (TokenPair, error)
	Logout(ctx context.Context, refreshToken string) error
	Refresh(context.Context, string) (TokenPair, error)
}

type Service struct {
	repo authRepository
}

func NewService(repo authRepository) Service {
	return Service{repo: repo}
}

func (s Service) Login(ctx context.Context, req loginRequest) (TokenPair, error) {
	id, hash, err := s.repo.Credentials(ctx, req.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return TokenPair{}, ErrInvalidCredentials
	}
	if err != nil {
		return TokenPair{}, err
	}

	err = bcrypt.CompareHashAndPassword(hash, []byte(req.Password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return TokenPair{}, ErrInvalidCredentials
	}
	if err != nil {
		return TokenPair{}, err
	}

	accessToken, err := GenerateAccessToken(id)
	if err != nil {
		return TokenPair{}, err
	}

	refreshToken, err := GenerateRefreshToken(id)
	if err != nil {
		return TokenPair{}, err
	}

	if err := s.repo.StoreRefreshToken(ctx, id, refreshToken.Claims.ID, hashToken(refreshToken.Raw), refreshToken.Claims.ExpiresAt.Time); err != nil {
		return TokenPair{}, err
	}

	return TokenPair{AccessToken: accessToken.Raw, RefreshToken: refreshToken.Raw}, nil
}

func (s Service) Logout(ctx context.Context, refreshToken string) error {
	access, ok := AccessTokenFromContext(ctx)

	// Verify rejects expired tokens. Logout still checks ownership before treating expiry as success.
	claims, err := VerifyRefreshTokenIgnoringTime(refreshToken)
	if !ok || err != nil || claims.Subject != access.Claims.Subject {
		return ErrInvalidRefreshToken
	}
	if !time.Now().Before(claims.ExpiresAt.Time) {
		return nil
	}

	return s.repo.RevokeRefreshToken(ctx, claims.ID)
}

func (s Service) Refresh(ctx context.Context, raw string) (TokenPair, error) {
	claims, err := Verify(raw)
	if err != nil || claims.Type != RefreshTokenType {
		return TokenPair{}, ErrInvalidRefreshToken
	}

	userID, _ := strconv.ParseInt(claims.Subject, 10, 64)
	storedHash, err := s.repo.FindRefreshTokenByTokenId(ctx, claims.ID)
	if errors.Is(err, ErrRefreshTokenNotFound) {
		return TokenPair{}, s.revokeUserRefreshTokens(ctx, userID)
	}
	if err != nil {
		return TokenPair{}, err
	}

	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashToken(raw))) != 1 {
		return TokenPair{}, ErrInvalidRefreshToken
	}

	access, err := GenerateAccessToken(userID)
	if err != nil {
		return TokenPair{}, err
	}

	refresh, err := GenerateRefreshToken(userID)
	if err != nil {
		return TokenPair{}, err
	}

	err = s.repo.RotateRefreshToken(ctx, claims.ID, userID, refresh.Claims.ID, hashToken(refresh.Raw), refresh.Claims.ExpiresAt.Time)
	if errors.Is(err, ErrRefreshTokenNotFound) {
		return TokenPair{}, s.revokeUserRefreshTokens(ctx, userID)
	}
	if err != nil {
		return TokenPair{}, err
	}

	return TokenPair{AccessToken: access.Raw, RefreshToken: refresh.Raw}, nil
}

func (s Service) revokeUserRefreshTokens(ctx context.Context, userID int64) error {
	if err := s.repo.RevokeAllRefreshTokensForUser(ctx, userID); err != nil {
		return err
	}
	return ErrInvalidRefreshToken
}
