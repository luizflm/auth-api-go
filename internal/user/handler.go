package user

import (
	"errors"
	"github.com/luizflm/auth-api-go/internal/logx"
	"net/http"

	"github.com/luizflm/auth-api-go/internal/json"
	"github.com/luizflm/auth-api-go/internal/validation"
)

type Handler struct {
	service Service
}

func NewHandler(service Service) Handler {
	return Handler{service: service}
}

type createUserRequest struct {
	Name     string `json:"name" validate:"required,min=2,max=255" example:"Test"`
	Email    string `json:"email" validate:"required,max=255,email" example:"test@example.com"`
	Password string `json:"password" validate:"required,min=8,max_bytes=72" example:"test-password"`
}

// CreateUser registers a new user.
//
//	@Summary	Register a new user
//	@Accept		json
//	@Produce	json
//	@Param		request	body		createUserRequest	true	"User registration details"
//	@Success	201		{object}	User				"Created user"
//	@Failure	400		{object}	json.ErrorResponse	"Invalid JSON or registration details"
//	@Failure	409		{object}	json.ErrorResponse	"Email already exists"
//	@Failure	500		{object}	json.ErrorResponse	"Internal server error"
//	@Router		/api/v1/register [post]
func (h Handler) CreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := json.Read(r, &req); err != nil {
		json.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := validation.Struct(req); err != nil {
		json.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	createdUser, err := h.service.CreateUser(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, ErrEmailAlreadyExists):
			json.WriteError(w, http.StatusConflict, ErrEmailAlreadyExists.Error())
		default:
			logx.FromContext(r.Context()).Error("user registration failed",
				"route", r.Pattern, "status", http.StatusInternalServerError, "error", err)
			json.WriteError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	json.Write(w, http.StatusCreated, createdUser)
}
