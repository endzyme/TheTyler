package handler

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/endzyme/the-tyler/web-app/internal/access"
	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
)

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

	for hash, age := range map[string]time.Duration{
		"still valid": 2 * 24 * time.Hour,
		"expired":     8 * 24 * time.Hour,
	} {
		usedAt := time.Now().Add(-age).UTC().Format("2006-01-02T15:04:05Z")
		if _, err := raw.Exec(`INSERT INTO used_tokens (token_hash, used_at) VALUES (?, ?)`, hash, usedAt); err != nil {
			t.Fatal(err)
		}
	}

	cfg := &config.Config{TokenExpiry: 7 * 24 * time.Hour}
	h, err := New(cfg, access.New(database, "salt"), database, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	h.deleteExpiredTokens(t.Context())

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
