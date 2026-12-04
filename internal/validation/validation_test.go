package validation

import (
	"strings"
	"testing"
)

func TestStruct(t *testing.T) {
	type signup struct {
		Name  string `json:"display_name,omitempty" validate:"required,min=2,max=5"`
		Email string `json:"email" validate:"required,email"`
	}
	type collection struct {
		Items []int `json:"items" validate:"min=2,max=3"`
	}
	type quantity struct {
		Count int `json:"count" validate:"min=2,max=4"`
	}
	type verification struct {
		Code string `json:"verification_code" validate:"len=6"`
	}
	type credentials struct {
		Password string `json:"password" validate:"max_bytes=72"`
	}

	tests := []struct {
		name  string
		input any
		want  string
	}{
		{"valid request", signup{Name: "Ada", Email: "ada@example.com"}, ""},
		{"at byte limit", credentials{Password: strings.Repeat("é", 36)}, ""},
		{"over byte limit", credentials{Password: strings.Repeat("é", 36) + "a"}, "password must be at most 72 bytes"},
		{"first error uses JSON name", signup{}, "display_name is required"},
		{"invalid email", signup{Name: "Ada", Email: "invalid"}, "email must be a valid email"},
		{"short string", signup{Name: "A"}, "display_name must be at least 2 characters"},
		{"long string", signup{Name: "Alexandra"}, "display_name must be at most 5 characters"},
		{"too few items", collection{}, "items must contain at least 2 items"},
		{"too many items", collection{Items: []int{1, 2, 3, 4}}, "items must contain at most 3 items"},
		{"below minimum", quantity{Count: 1}, "count must be at least 2"},
		{"above maximum", quantity{Count: 5}, "count must be at most 4"},
		{"tag with no custom message", verification{Code: "123"}, "verification_code is invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Struct(tt.input)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tt.want {
				t.Errorf("Struct() error = %v, want %q", err, tt.want)
			}
		})
	}
}
