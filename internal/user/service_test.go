package user

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/bcrypt"
)

type mockUserRepository struct {
	create func(context.Context, *User) error
}

func (m mockUserRepository) Create(ctx context.Context, u *User) error {
	return m.create(ctx, u)
}

func TestCreateUserService(t *testing.T) {
	req := createUserRequest{Name: "Test User", Email: "test@example.com", Password: "test-password"}
	repo := mockUserRepository{create: func(_ context.Context, u *User) error {
		u.ID = 1
		return nil
	}}

	got, err := NewService(repo).CreateUser(t.Context(), req)

	assert.NoError(t, err)
	assert.Equal(t, int64(1), got.ID)
}

func TestCreateUserServiceErrors(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	tests := []struct {
		name     string
		ctx      context.Context
		password string
		repoErr  error
		wantErr  error
	}{
		{name: "canceled context", ctx: canceled, password: "test-password", wantErr: context.Canceled},
		{name: "password exceeds bcrypt limit", ctx: t.Context(), password: strings.Repeat("a", 73), wantErr: bcrypt.ErrPasswordTooLong},
		{name: "repository error", ctx: t.Context(), password: "test-password", repoErr: ErrEmailAlreadyExists, wantErr: ErrEmailAlreadyExists},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := mockUserRepository{create: func(context.Context, *User) error {
				return tt.repoErr
			}}

			got, err := NewService(repo).CreateUser(tt.ctx, createUserRequest{Password: tt.password})

			assert.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, User{}, got)
		})
	}
}
