package logx

import (
	"context"
	"log/slog"
	"os"
	"strings"
)

var level slog.LevelVar

func New() *slog.Logger {
	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level:       &level,
		AddSource:   true,
		ReplaceAttr: redact,
	})
	service := os.Getenv("SERVICE_NAME")
	if service == "" {
		service = "auth-api"
	}
	return slog.New(handler).With(
		"service", service,
		"env", os.Getenv("ENV"),
	)
}

func SetLevel(l slog.Level) {
	level.Set(l)
}

func redact(_ []string, a slog.Attr) slog.Attr {
	switch strings.ToLower(a.Key) {
	case "password", "token", "access_token", "refresh_token",
		"authorization", "api_key", "x-api-key":
		return slog.String(a.Key, "[redacted]")
	}
	return a
}

type loggerKey struct{}

func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey{}, logger)
}

func FromContext(ctx context.Context) *slog.Logger {
	if logger, ok := ctx.Value(loggerKey{}).(*slog.Logger); ok && logger != nil {
		return logger
	}
	return slog.Default()
}
