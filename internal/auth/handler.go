package auth

import (
	"errors"
	"net/http"

	"github.com/luizflm/auth-api-go/internal/json"
	"github.com/luizflm/auth-api-go/internal/logx"
	"github.com/luizflm/auth-api-go/internal/validation"
)

type Handler struct {
	service authService
}

func NewHandler(service authService) Handler {
	return Handler{service: service}
}

type loginRequest struct {
	Email    string `json:"email" validate:"required,max=255,email"`
	Password string `json:"password" validate:"required,max_bytes=72"`
}

type loginResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// Login authenticates a registered user.
//
// @Summary Log in with email and password
// @Accept json
// @Produce json
// @Param request body loginRequest true "Login credentials"
// @Success 200 {object} loginResponse
// @Failure 400 {object} json.ErrorResponse
// @Failure 401 {object} json.ErrorResponse
// @Failure 500 {object} json.ErrorResponse
// @Router /api/v1/login [post]
func (h Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.Read(r, &req); err != nil {
		json.WriteError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if err := validation.Struct(req); err != nil {
		json.WriteError(w, http.StatusBadRequest, "invalid login details")
		return
	}

	tokens, err := h.service.Login(r.Context(), req)
	if errors.Is(err, ErrInvalidCredentials) {
		json.WriteError(w, http.StatusUnauthorized, ErrInvalidCredentials.Error())
		return
	}
	if err != nil {
		logx.FromContext(r.Context()).Error("login failed",
			"route", r.Pattern, "status", http.StatusInternalServerError, "error", err)
		json.WriteError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	json.Write(w, http.StatusOK, loginResponse{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(accessTokenLifetime.Seconds()),
	})
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

// Logout revokes the provided refresh token.
//
// @Summary Log out
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body logoutRequest true "Refresh token to revoke"
// @Success 204 "No Content"
// @Failure 400 {object} json.ErrorResponse
// @Failure 401 {object} json.ErrorResponse
// @Failure 500 {object} json.ErrorResponse
// @Router /api/v1/logout [post]
func (h Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var req logoutRequest
	if err := json.Read(r, &req); err != nil {
		json.WriteError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if err := validation.Struct(req); err != nil {
		json.WriteError(w, http.StatusBadRequest, "refresh_token is required")
		return
	}

	err := h.service.Logout(r.Context(), req.RefreshToken)
	if errors.Is(err, ErrInvalidRefreshToken) {
		json.WriteError(w, http.StatusBadRequest, ErrInvalidRefreshToken.Error())
		return
	}
	if err != nil {
		logx.FromContext(r.Context()).Error("logout failed",
			"route", r.Pattern, "status", http.StatusInternalServerError, "error", err)
		json.WriteError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type refreshResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

// Refresh rotates the provided refresh token.
//
// @Summary Refresh tokens
// @Accept json
// @Produce json
// @Param request body refreshRequest true "Refresh token to rotate"
// @Success 200 {object} refreshResponse
// @Failure 400 {object} json.ErrorResponse
// @Failure 401 {object} json.ErrorResponse
// @Failure 500 {object} json.ErrorResponse
// @Router /api/v1/refresh [post]
func (h Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := json.Read(r, &req); err != nil {
		json.WriteError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if err := validation.Struct(req); err != nil {
		json.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	tokens, err := h.service.Refresh(r.Context(), req.RefreshToken)
	if errors.Is(err, ErrInvalidRefreshToken) {
		json.WriteError(w, http.StatusUnauthorized, ErrInvalidRefreshToken.Error())
		return
	}
	if err != nil {
		logx.FromContext(r.Context()).Error("refresh failed",
			"route", r.Pattern, "status", http.StatusInternalServerError, "error", err)
		json.WriteError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	json.Write(w, http.StatusOK, refreshResponse{AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken, ExpiresIn: int64(accessTokenLifetime.Seconds())})
}
