package integration_test

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/luizflm/auth-api-go/internal/database"
	"github.com/luizflm/auth-api-go/internal/server"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

type testSuite struct {
	container *postgres.PostgresContainer
	db        *sql.DB
}

var suite testSuite

const testJWTSecret = "integration-test-signing-key-32-bytes"

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		m.Run()
		return
	}

	defer func() {
		if err := suite.Cleanup(); err != nil {
			panic(err)
		}
	}()
	if err := suite.setup(context.Background()); err != nil {
		panic(err)
	}
	m.Run()
}

func (s *testSuite) setup(ctx context.Context) error {
	migrations, err := filepath.Glob("../../internal/database/migrations/*.up.sql")
	if err != nil {
		return err
	}
	if len(migrations) == 0 {
		return errors.New("no SQL migrations found")
	}

	s.container, err = postgres.Run(ctx, "postgres:19",
		postgres.WithDatabase("test_auth_api"),
		postgres.WithOrderedInitScripts(migrations...),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		return err
	}

	dsn, err := s.container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return err
	}
	s.db, err = database.OpenPostgres(ctx, dsn)
	return err
}

func (s *testSuite) Cleanup() error {
	var dbErr, containerErr error
	if s.db != nil {
		dbErr = s.db.Close()
	}
	if s.container != nil {
		containerErr = testcontainers.TerminateContainer(s.container)
	}
	return errors.Join(dbErr, containerErr)
}

func setupTestServer(t *testing.T) (*httptest.Server, *sql.DB) {
	t.Helper()
	db := setupTestDB(t)
	t.Setenv("JWT_SECRET", testJWTSecret)
	ts := httptest.NewServer(server.NewRouter(db))
	t.Cleanup(ts.Close)
	return ts, db
}

func setupTestDB(t *testing.T) *sql.DB {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test in short mode")
	}

	// Tests using the shared database run sequentially so each reset is isolated.
	_, err := suite.db.ExecContext(t.Context(), "TRUNCATE TABLE refresh_tokens, users RESTART IDENTITY")
	require.NoError(t, err)
	return suite.db
}
