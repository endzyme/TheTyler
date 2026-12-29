package access

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endzyme/the-tyler/web-app/internal/db"
)

// stalledMailer delivers one mail after firstSend, then stops responding.
type stalledMailer struct {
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

func TestStalledMailServerDoesNotBlockExpiry(t *testing.T) {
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
			if _, err := database.SaveIPRecord(t.Context(), addr, "203.0.113.7"); err != nil {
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
		New(database, "salt").expireIPs(t.Context(), mailer, "https://x")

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

type discardMailer struct{}

func (discardMailer) SendExpiryNotice(context.Context, string, string) error { return nil }

func TestRunExpiryRemovesExpiredIPsEveryHour(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	synctest.Test(t, func(t *testing.T) {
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
		s := New(database, "salt")
		if err := s.AddEmail(t.Context(), user); err != nil {
			t.Fatal(err)
		}
		client := s.Connect("hash", "192.0.2.1", "test")

		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			s.RunExpiry(ctx, discardMailer{}, "")
		}()

		for _, wait := range []time.Duration{expiryStartDelay, expiryInterval} {
			if _, err := s.AuthorizeIP(t.Context(), user, ip); err != nil {
				t.Fatal(err)
			}
			if snap, err := client.Snapshot(t.Context()); err != nil || len(snap.IPs) != 1 {
				t.Fatalf("before expiry: snapshot = %+v, %v; want one IP", snap, err)
			}
			<-client.Changed() // the signal from AuthorizeIP
			if _, err := raw.Exec(`UPDATE ip_records SET authed_at = '1990-01-01T00:00:00Z'`); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			<-client.Changed()
			if got := time.Since(start); got != wait {
				t.Errorf("signaled after %s, want %s", got, wait)
			}
			if snap, err := client.Snapshot(t.Context()); err != nil || len(snap.IPs) != 0 {
				t.Errorf("after expiry: snapshot = %+v, %v; want no IPs", snap, err)
			}
			synctest.Wait()
		}

		cancel()
		<-stopped
	})
}

// shutdownMailer has the app shut down in the middle of its first send.
type shutdownMailer struct {
	shutdown context.CancelFunc
	sends    int
}

func (m *shutdownMailer) SendExpiryNotice(ctx context.Context, _, _ string) error {
	m.sends++
	m.shutdown()
	return ctx.Err()
}

func TestShutdownFinishesAndRecordsTheCurrentNotice(t *testing.T) {
	s := newService(t, 0) // every IP is expired at once
	for _, addr := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		if err := s.AddEmail(t.Context(), addr); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AuthorizeIP(t.Context(), addr, ip); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	mailer := &shutdownMailer{shutdown: cancel}
	s.expireIPs(ctx, mailer, "https://x")

	if mailer.sends != 1 {
		t.Errorf("started %d sends, want none after shutdown began", mailer.sends)
	}
	unnotified, err := s.db.ListExpiredUnnotifiedEmails(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(unnotified) != 2 {
		t.Errorf("%d users left to notify, want 2: the sent notice was not recorded", len(unnotified))
	}
}
