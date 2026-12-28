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
		New(database, "salt").ExpireIPs(t.Context(), mailer, "https://x")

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
