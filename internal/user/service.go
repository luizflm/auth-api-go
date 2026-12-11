package user

import (
	"context"

	"golang.org/x/crypto/bcrypt"
)

type Service interface {
	GetByID(ctx context.Context, id int64) (User, error)
	CreateUser(ctx context.Context, req createUserRequest) (User, error)
}

type UserService struct {
	repo Repository
}

func NewService(repo Repository) UserService {
	return UserService{repo: repo}
}

func (s UserService) CreateUser(ctx context.Context, req createUserRequest) (User, error) {
	if err := ctx.Err(); err != nil {
		return User{}, err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}

	u := User{
		Name:     req.Name,
		Email:    req.Email,
		Password: string(hash),
	}
	if err := s.repo.Create(ctx, &u); err != nil {
		return User{}, err
	}
	return u, nil
}

func (s UserService) GetByID(ctx context.Context, id int64) (User, error) {
	return s.repo.GetByID(ctx, id)
}
