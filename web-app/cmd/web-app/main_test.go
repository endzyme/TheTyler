package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	"github.com/endzyme/the-tyler/web-app/internal/email"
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

// stalledMailer delivers one mail after firstSend, then stops responding.
type stalledMailer struct {
	email.Mailer
	firstSend time.Duration
	sends     int
}

func (m *stalledMailer) SendExpiryNotice(ctx context.Context, _, _ string) error {
	m.sends++
	if m.sends == 1 {
		time.Sleep(m.firstSend)
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestStalledMailServerDoesNotBlockMaintenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	synctest.Test(t, func(t *testing.T) {
		database, err := db.Open("file:"+path, 90)
		if err != nil {
			t.Fatal(err)
		}
		defer database.Close()
		for i := range 20 {
			addr := fmt.Sprintf("user%d@example.com", i)
			if err := database.AddAuthorizedEmail(t.Context(), addr); err != nil {
				t.Fatal(err)
			}
			if err := database.UpsertIPRecord(t.Context(), addr, "203.0.113.7"); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if _, err := raw.Exec(`UPDATE ip_records SET authed_at = '1990-01-01T00:00:00Z'`); err != nil {
			t.Fatal(err)
		}

		// Not a multiple of the send timeout, so the run's limit expires in the
		// middle of a send and never at the same instant as the send's own limit.
		mailer := &stalledMailer{firstSend: 10 * time.Second}
		start := time.Now()
		runMaintenanceOnce(t.Context(), database, mailer, internalgrpc.NewServer(database, "salt"), &config.Config{})

		if got := time.Since(start); got != expiryNoticesTimeout {
			t.Errorf("run took %s, want %s", got, expiryNoticesTimeout)
		}
		// 10s for the first, nine full 30s timeouts, and one cut off after 20s.
		if mailer.sends != 11 {
			t.Errorf("tried %d recipients, want 11", mailer.sends)
		}
		unnotified, err := database.ListExpiredUnnotifiedEmails(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(unnotified) != 19 {
			t.Errorf("%d users left to notify, want all but the first", len(unnotified))
		}
	})
}
