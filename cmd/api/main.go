package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/luizflm/auth-api-go/internal/server"
)

func main() {
	if err := run(); err != nil {
		log.Printf("HTTP server failed, error: %v", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := server.New(":8080")
	log.Printf("HTTP server running on port %s", srv.Addr)
	if err := server.Run(ctx, srv); err != nil {
		return err
	}
	log.Print("HTTP server stopped")
	return nil
}
