package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/luizflm/auth-api-go/internal/config"
	"github.com/luizflm/auth-api-go/internal/database"
	"github.com/luizflm/auth-api-go/internal/logx"
	"github.com/luizflm/auth-api-go/internal/server"
)

// @title Auth API
// @version 1
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description Use Bearer followed by your access token.
func main() {
	slog.SetDefault(logx.New())
	if err := run(); err != nil {
		slog.Error("application failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := database.OpenPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("initialize database: %w", err)
	}
	defer db.Close()

	router := server.NewRouter(db)
	srv := server.New(":"+cfg.Port, router)
	slog.Info("starting HTTP server", "addr", srv.Addr)
	if err := server.Run(ctx, srv); err != nil {
		return err
	}
	slog.Info("HTTP server stopped", "addr", srv.Addr)
	return nil
}
