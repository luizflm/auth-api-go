package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type authService interface {
	Login(context.Context, loginRequest) (TokenPair, error)
	Logout(ctx context.Context, refreshToken string) error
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
