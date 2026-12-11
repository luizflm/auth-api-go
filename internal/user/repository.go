package user

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

type Repository interface {
	GetByID(ctx context.Context, id int64) (User, error)
	Create(ctx context.Context, user *User) error
}

type UserRepository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) UserRepository {
	return UserRepository{db: db}
}

func (r UserRepository) Create(ctx context.Context, u *User) error {
	const query = `INSERT INTO users (name, email, password)
		VALUES ($1, $2, $3)
		RETURNING id, created_at;`
	err := r.db.QueryRowContext(ctx, query, u.Name, u.Email, u.Password).Scan(&u.ID, &u.CreatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "users_email_key" {
		return ErrEmailAlreadyExists
	}
	return err
}

func (r UserRepository) GetByID(ctx context.Context, id int64) (User, error) {
	const query = "SELECT id, name, email, created_at FROM users WHERE id = $1"
	var u User
	err := r.db.QueryRowContext(ctx, query, id).Scan(&u.ID, &u.Name, &u.Email, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, err
	}
	return u, nil
}
