package auth

import (
	"context"
	"database/sql"
	"time"
)

type authRepository interface {
	Credentials(ctx context.Context, email string) (int64, []byte, error)
	StoreRefreshToken(ctx context.Context, userID int64, tokenID, tokenHash string, expiresAt time.Time) error
	RevokeRefreshToken(ctx context.Context, tokenID string) error
}

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) Repository {
	return Repository{db: db}
}

func (r Repository) Credentials(ctx context.Context, email string) (id int64, hash []byte, err error) {
	err = r.db.QueryRowContext(ctx, "SELECT id, password FROM users WHERE email = $1", email).Scan(&id, &hash)
	return
}

func (r Repository) StoreRefreshToken(ctx context.Context, userID int64, tokenID, tokenHash string, expiresAt time.Time) error {
	_, err := r.db.ExecContext(ctx,
		"INSERT INTO refresh_tokens (user_id, token_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
		userID, tokenID, tokenHash, expiresAt)
	return err
}

func (r Repository) RevokeRefreshToken(ctx context.Context, tokenID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = NOW()
		WHERE token_id = $1 AND revoked_at IS NULL`, tokenID)
	return err
}
