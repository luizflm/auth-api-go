package auth

import (
	"net/http"
	"os"
)

const refreshCookieName = "refresh_token"

// An empty token expires the cookie with the same scope used at login.
func setRefreshCookie(w http.ResponseWriter, token string) {
	maxAge := int(refreshTokenLifetime.Seconds())
	if token == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    token,
		Path:     "/api/v1",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   os.Getenv("ENV") != "development",
		SameSite: http.SameSiteLaxMode,
	})
}
