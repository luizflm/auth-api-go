package json_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luizflm/auth-api-go/internal/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWrite(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		data     any
		wantBody string
	}{
		{"created object", http.StatusCreated, map[string]string{"name": "Ada"}, `{"name":"Ada"}`},
		{"array", http.StatusOK, []int{1, 2}, `[1,2]`},
		{"nil value", http.StatusAccepted, nil, `null`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			json.Write(rec, tt.status, tt.data)
			assertJSONResponse(t, rec, tt.status, tt.wantBody)
		})
	}
}

func TestWriteError(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		message  string
		wantBody string
	}{
		{"quoted field name", http.StatusBadRequest, `unknown field "id"`, `{"error":"unknown field \"id\""}`},
		{"empty message", http.StatusInternalServerError, "", `{"error":""}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			json.WriteError(rec, tt.status, tt.message)
			assertJSONResponse(t, rec, tt.status, tt.wantBody)
		})
	}
}

func assertJSONResponse(t *testing.T, rec *httptest.ResponseRecorder, status int, wantBody string) {
	t.Helper()
	resp := rec.Result()
	defer resp.Body.Close()
	assert.Equal(t, status, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.JSONEq(t, wantBody, rec.Body.String())
}

func TestRead(t *testing.T) {
	type payload struct {
		Name string `json:"display_name"`
	}
	tests := []struct {
		name    string
		body    string
		want    payload
		wantErr bool
	}{
		{"populated object", `{"display_name":"Ada"}`, payload{Name: "Ada"}, false},
		{"empty object", `{}`, payload{}, false},
		{"ignores unknown field", `{"test":"test","display_name":"Ada"}`, payload{Name: "Ada"}, false},
		{"wrong field type", `{"display_name":42}`, payload{}, true},
		{"malformed JSON", `{"display_name":`, payload{}, true},
		{"empty body", "", payload{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			var got payload
			err := json.Read(req, &got)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
