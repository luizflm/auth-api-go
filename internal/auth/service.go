package auth

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const tokenLifetime = 24 * time.Hour

type credentialsRepository interface {
	Credentials(ctx context.Context, email string) (int64, []byte, error)
}

type Service struct {
	repo credentialsRepository
}

func NewService(repo credentialsRepository) Service {
	return Service{repo: repo}
}

func (s Service) Login(ctx context.Context, email, password string) (string, error) {
	id, hash, err := s.repo.Credentials(ctx, email)

	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInvalidCredentials
	}
	if err != nil {
		return "", err
	}

	err = bcrypt.CompareHashAndPassword(hash, []byte(password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return "", ErrInvalidCredentials
	}
	if err != nil {
		return "", err
	}

	return generateToken(strconv.FormatInt(id, 10))
}

func generateToken(userID string) (string, error) {
	claims := jwt.MapClaims{
		"user_id": userID,
		"exp":     time.Now().Add(time.Hour * 24).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(os.Getenv("JWT_SECRET")))
}
