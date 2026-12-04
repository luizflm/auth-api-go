package validation

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/go-playground/validator/v10"
)

var validate = validator.New()

func init() {
	validate.RegisterValidation("max_bytes", validateMaxBytes)
	validate.RegisterTagNameFunc(func(field reflect.StructField) string {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		return name
	})
}

func validateMaxBytes(fl validator.FieldLevel) bool {
	limit, err := strconv.Atoi(fl.Param())
	field := fl.Field()
	return err == nil && field.Kind() == reflect.String && field.Len() <= limit
}

// Struct validates a request and returns its first field error.
func Struct(input any) error {
	err := validate.Struct(input)
	if fields, ok := err.(validator.ValidationErrors); ok {
		return formatValidationError(fields[0])
	}
	return err
}

func formatValidationError(e validator.FieldError) error {
	switch e.Tag() {
	case "required":
		return fmt.Errorf("%s is required", e.Field())
	case "email":
		return fmt.Errorf("%s must be a valid email", e.Field())
	case "min":
		return formatBoundError(e, "at least")
	case "max":
		return formatBoundError(e, "at most")
	case "max_bytes":
		return fmt.Errorf("%s must be at most %s bytes", e.Field(), e.Param())
	default:
		return fmt.Errorf("%s is invalid", e.Field())
	}
}

func formatBoundError(e validator.FieldError, bound string) error {
	switch e.Kind() {
	case reflect.String:
		return fmt.Errorf("%s must be %s %s characters", e.Field(), bound, e.Param())
	case reflect.Array, reflect.Slice, reflect.Map:
		return fmt.Errorf("%s must contain %s %s items", e.Field(), bound, e.Param())
	default:
		return fmt.Errorf("%s must be %s %s", e.Field(), bound, e.Param())
	}
}
