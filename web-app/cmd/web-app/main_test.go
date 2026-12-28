package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/endzyme/the-tyler/web-app/internal/config"
)

func TestHSTSDoesNotCoverSubdomains(t *testing.T) {
	rec := httptest.NewRecorder()
	securityHeaders(&config.Config{SecureCookie: true}, http.NotFoundHandler()).
		ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=63072000" {
		t.Errorf("Strict-Transport-Security = %q", got)
	}
}
