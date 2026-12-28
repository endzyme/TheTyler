package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	internalgrpc "github.com/endzyme/the-tyler/web-app/internal/grpc"
)

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	database, err := db.Open("file:"+filepath.Join(t.TempDir(), "app.db"), 90)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	h, err := New(&config.Config{}, database, nil, internalgrpc.NewServer(database, "salt"), "test")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestGetRoutes(t *testing.T) {
	mux := http.NewServeMux()
	newTestHandler(t).RegisterRoutes(mux)
	for path, want := range map[string]int{
		"/":          http.StatusOK,
		"/?a=b":      http.StatusOK,
		"/submit":    http.StatusSeeOther,
		"/authorize": http.StatusSeeOther,
		"/nope":      http.StatusNotFound,
		"/admin/x":   http.StatusNotFound,
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
}

func TestAdminAddStoresOnlyTheAddress(t *testing.T) {
	h := newTestHandler(t)
	form := url.Values{"action": {"add"}, "email": {"Bob <bob@example.com>"}}
	req := httptest.NewRequest("POST", "/admin/emails", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.adminEmails(httptest.NewRecorder(), req)

	emails, err := h.db.ListAuthorizedEmails(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(emails) != 1 || emails[0].Email != "bob@example.com" {
		t.Fatalf("stored %+v, want only bob@example.com", emails)
	}
}
