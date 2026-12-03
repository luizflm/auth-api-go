package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/luizflm/auth-api-go/internal/config"
	"github.com/luizflm/auth-api-go/internal/database"
	"github.com/luizflm/auth-api-go/internal/server"
)

func main() {
	if err := run(); err != nil {
		log.Printf("application failed, error: %v", err)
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

	srv := server.New(":" + cfg.Port)
	log.Printf("HTTP server running on port %s", srv.Addr)
	if err := server.Run(ctx, srv); err != nil {
		return err
	}
	log.Print("HTTP server stopped")
	return nil
}
