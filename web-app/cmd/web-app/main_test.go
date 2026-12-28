package main

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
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
