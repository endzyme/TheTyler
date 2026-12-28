package main

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	internalgrpc "github.com/endzyme/the-tyler/web-app/internal/grpc"
	"github.com/endzyme/the-tyler/web-app/internal/grpctest"
)

func TestMaintenancePushesExpiredIPRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	database, err := db.Open("file:"+path, 90)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.UpsertIPRecord(t.Context(), "a@example.com", "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	grpctest.CreateKey(t, database, "key")

	grpcSrv, stream, first := grpctest.Subscribe(t, database, "key")
	if len(first.GetIps()) != 1 {
		t.Fatalf("initial IPs = %v, want one", first.GetIps())
	}

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE ip_records SET authed_at = '2020-01-01T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}

	runMaintenanceOnce(t.Context(), database, nil, grpcSrv, &config.Config{})

	next, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if len(next.GetIps()) != 0 {
		t.Fatalf("expired IPs still pushed: %v", next.GetIps())
	}
}

func TestUsedTokenRecordOutlivesToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	database, err := db.Open("file:"+path, 90)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	cfg := &config.Config{TokenExpiry: 7 * 24 * time.Hour}
	for hash, age := range map[string]time.Duration{
		"still valid": 2 * 24 * time.Hour,
		"expired":     8 * 24 * time.Hour,
	} {
		usedAt := time.Now().Add(-age).UTC().Format("2006-01-02T15:04:05Z")
		if _, err := raw.Exec(`INSERT INTO used_tokens (token_hash, used_at) VALUES (?, ?)`, hash, usedAt); err != nil {
			t.Fatal(err)
		}
	}

	runMaintenanceOnce(t.Context(), database, nil, internalgrpc.NewServer(database, "salt"), cfg)

	for hash, want := range map[string]bool{"still valid": true, "expired": false} {
		got, err := database.IsTokenUsed(t.Context(), hash)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("record of %s token kept = %v, want %v", hash, got, want)
		}
	}
}

func TestHSTSDoesNotCoverSubdomains(t *testing.T) {
	rec := httptest.NewRecorder()
	securityHeaders(&config.Config{SecureCookie: true}, http.NotFoundHandler()).
		ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=63072000" {
		t.Errorf("Strict-Transport-Security = %q", got)
	}
}
