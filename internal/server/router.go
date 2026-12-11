package server

import (
	"database/sql"
	"net/http"

	"github.com/luizflm/auth-api-go/internal/auth"

	_ "github.com/luizflm/auth-api-go/docs"
	"github.com/luizflm/auth-api-go/internal/json"
	"github.com/luizflm/auth-api-go/internal/middleware"
	"github.com/luizflm/auth-api-go/internal/user"
	httpSwagger "github.com/swaggo/http-swagger/v2"
)

func NewRouter(db *sql.DB) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /swagger/", httpSwagger.Handler())

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		json.Write(w, http.StatusOK, map[string]string{"status": "healthy"})
	})

	registerUserRoutes(mux, db)
	registerAuthRoutes(mux, db)

	return middleware.Apply(mux)
}

func registerUserRoutes(mux *http.ServeMux, db *sql.DB) {
	repo := user.NewRepository(db)
	svc := user.NewService(repo)
	handler := user.NewHandler(svc)
	mux.HandleFunc("POST /api/v1/register", handler.CreateUser)
	mux.Handle("GET /api/v1/me", middleware.RequireAuth(http.HandlerFunc(handler.Me)))
}

func registerAuthRoutes(mux *http.ServeMux, db *sql.DB) {
	repo := auth.NewRepository(db)
	svc := auth.NewService(repo)
	handler := auth.NewHandler(svc)
	mux.HandleFunc("POST /api/v1/login", handler.Login)
	mux.HandleFunc("POST /api/v1/refresh", handler.Refresh)
	mux.Handle("POST /api/v1/logout", middleware.RequireAuth(http.HandlerFunc(handler.Logout)))
}
