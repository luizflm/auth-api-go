package database

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestOpenPostgresInvalidConfiguration(t *testing.T) {
	for _, value := range []string{"", "   ", "postgres://user:secret@localhost:invalid/db"} {
		db, err := OpenPostgres(context.Background(), value)
		if db != nil {
			db.Close()
			t.Fatal("expected no pool for invalid configuration")
		}
		if err == nil {
			t.Fatal("expected configuration error")
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatal("error exposed credentials")
		}
	}
}

func TestOpenPostgresCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	db, err := OpenPostgres(ctx, "postgres://user:secret@localhost:5432/db?sslmode=disable")
	if db != nil {
		db.Close()
		t.Fatal("expected no pool after failed ping")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}
