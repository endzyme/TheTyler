package handler

import (
	"net/http/httptest"
	"testing"
)

func TestExtractIPUsesForwardedForOnlyWhenTrusted(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")

	if got := extractIP(r, false); got != "192.0.2.1" {
		t.Errorf("untrusted: got %q, want the connecting address", got)
	}
	if got := extractIP(r, true); got != "203.0.113.7" {
		t.Errorf("trusted: got %q, want the forwarded address", got)
	}
}
