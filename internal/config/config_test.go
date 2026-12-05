package config

import (
	"os"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("x", 32))
	for _, tt := range []struct {
		name    string
		value   string
		unset   bool
		want    string
		wantErr bool
	}{
		{name: "unset", unset: true, want: "8080"},
		{name: "empty", want: "8080"},
		{name: "custom", value: "9090", want: "9090"},
		{name: "minimum", value: "1", want: "1"},
		{name: "maximum", value: "65535", want: "65535"},
		{name: "invalid", value: "invalid", wantErr: true},
		{name: "zero", value: "0", wantErr: true},
		{name: "negative", value: "-1", wantErr: true},
		{name: "out of range", value: "65536", wantErr: true},
		{name: "fraction", value: "1.5", wantErr: true},
		{name: "overflow", value: "999999999999999999999", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PORT", tt.value)
			if tt.unset {
				if err := os.Unsetenv("PORT"); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Load()
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "PORT") {
					t.Fatalf("Load() error = %v, want error naming PORT", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Port != tt.want {
				t.Fatalf("Load().Port = %q, want %q", got.Port, tt.want)
			}
		})
	}
}

func TestLoadJWTSecret(t *testing.T) {
	t.Setenv("PORT", "8080")
	for _, tt := range []struct {
		name    string
		value   string
		unset   bool
		wantErr bool
	}{
		{name: "unset", unset: true, wantErr: true},
		{name: "empty", wantErr: true},
		{name: "31 bytes", value: strings.Repeat("x", 31), wantErr: true},
		{name: "32 bytes", value: strings.Repeat("é", 16)},
		{name: "33 bytes", value: strings.Repeat("x", 33)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("JWT_SECRET", tt.value)
			if tt.unset {
				if err := os.Unsetenv("JWT_SECRET"); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Load()
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "JWT_SECRET") {
					t.Fatalf("Load() error = %v, want error naming JWT_SECRET", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.JWTSecret != tt.value {
				t.Fatal("Load().JWTSecret does not match the environment")
			}
		})
	}
}

func TestGetEnv(t *testing.T) {
	const key = "CONFIG_TEST_GET_ENV"
	const fallback = "default"

	for _, tt := range []struct {
		name  string
		value string
		unset bool
		want  string
	}{
		{name: "unset", unset: true, want: fallback},
		{name: "empty", want: fallback},
		{name: "set", value: "custom", want: "custom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(key, tt.value)
			if tt.unset {
				if err := os.Unsetenv(key); err != nil {
					t.Fatal(err)
				}
			}

			if got := getEnv(key, fallback); got != tt.want {
				t.Fatalf("getEnv(%q, %q) = %q, want %q", key, fallback, got, tt.want)
			}
		})
	}
}

func TestLoadDatabaseURL(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("x", 32))
	for _, tt := range []struct {
		name  string
		value string
		unset bool
	}{
		{name: "unset", unset: true},
		{name: "empty"},
		{name: "configured", value: "postgres://user:password@localhost:5432/auth_api?sslmode=disable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PORT", "8080")
			t.Setenv("DATABASE_URL", tt.value)
			if tt.unset {
				if err := os.Unsetenv("DATABASE_URL"); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if got.DatabaseURL != tt.value {
				t.Fatal("Load().DatabaseURL does not match the environment")
			}
		})
	}
}
