package main

import (
	"errors"
	"log"
	"net/http"
	"os"

	"github.com/luizflm/auth-api-go/internal/server"
)

func main() {
	srv := server.New(":8080")
	log.Printf("HTTP server running on port %s", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("HTTP server failed, error: %v", err)
		os.Exit(1)
	}
}
