package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type authRepository interface {
	Credentials(ctx context.Context, email string) (int64, []byte, error)
	StoreRefreshToken(ctx context.Context, userID int64, tokenID, tokenHash string, expiresAt time.Time) error
	RevokeRefreshToken(ctx context.Context, tokenID string) error
	FindRefreshTokenByTokenId(context.Context, string) (string, error)
	RevokeAllRefreshTokensForUser(context.Context, int64) error
	RotateRefreshToken(ctx context.Context, oldID string, userID int64, tokenID, tokenHash string, expiresAt time.Time) error
}

type Repository struct {
	db *sql.DB
}

func NewRepository(db *sql.DB) Repository {
	return Repository{db: db}
}

const selectCredentials = `SELECT id, password FROM users WHERE email = $1`

func (r Repository) Credentials(ctx context.Context, email string) (id int64, hash []byte, err error) {
	err = r.db.QueryRowContext(ctx, selectCredentials, email).Scan(&id, &hash)
	return
}

const insertRefreshToken = `INSERT INTO refresh_tokens (user_id, token_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)`

func (r Repository) StoreRefreshToken(ctx context.Context, userID int64, tokenID, tokenHash string, expiresAt time.Time) error {
	_, err := r.db.ExecContext(ctx,
		insertRefreshToken,
		userID, tokenID, tokenHash, expiresAt)
	return err
}

const revokeRefreshToken = `UPDATE refresh_tokens SET revoked_at = NOW()
		WHERE token_id = $1 AND revoked_at IS NULL`

func (r Repository) RevokeRefreshToken(ctx context.Context, tokenID string) error {
	_, err := r.db.ExecContext(ctx, revokeRefreshToken, tokenID)
	return err
}

const selectActiveRefreshTokenHash = `SELECT token_hash FROM refresh_tokens
		WHERE token_id = $1 AND revoked_at IS NULL AND expires_at > NOW()`

func (r Repository) FindRefreshTokenByTokenId(ctx context.Context, tokenID string) (string, error) {
	var hash string
	err := r.db.QueryRowContext(ctx, selectActiveRefreshTokenHash, tokenID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrRefreshTokenNotFound
	}
	return hash, err
}

const revokeUserRefreshTokens = `UPDATE refresh_tokens SET revoked_at = NOW()
		WHERE user_id = $1 AND revoked_at IS NULL`

func (r Repository) RevokeAllRefreshTokensForUser(ctx context.Context, userID int64) error {
	_, err := r.db.ExecContext(ctx, revokeUserRefreshTokens, userID)
	return err
}

const revokeRefreshTokenForRotation = `UPDATE refresh_tokens SET revoked_at = NOW()
		WHERE token_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > NOW()
		RETURNING token_id`

func (r Repository) RotateRefreshToken(ctx context.Context, oldID string, userID int64, tokenID, tokenHash string, expiresAt time.Time) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var revokedID string
	err = tx.QueryRowContext(ctx, revokeRefreshTokenForRotation, oldID, userID).Scan(&revokedID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRefreshTokenNotFound
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, insertRefreshToken, userID, tokenID, tokenHash, expiresAt)
	if err != nil {
		return err
	}
	return tx.Commit()
}
