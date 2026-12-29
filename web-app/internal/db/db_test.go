package db

import (
	"context"
	"path/filepath"
	"testing"
)

func openTest(t *testing.T, ttlDays int) *DB {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "test.db")
	d, err := Open(dsn, ttlDays)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func mustAddEmails(t *testing.T, d *DB, emails ...string) {
	t.Helper()
	for _, e := range emails {
		if err := d.AddAuthorizedEmail(t.Context(), e); err != nil {
			t.Fatalf("add email %s: %v", e, err)
		}
	}
}

func mustSaveIP(t *testing.T, d *DB, email, ip string) {
	t.Helper()
	if saved, err := d.SaveIPRecord(t.Context(), email, ip); err != nil || !saved {
		t.Fatalf("save %s for %s = %v, %v; want saved", ip, email, saved, err)
	}
}

func TestAPIKeyCIDRs(t *testing.T) {
	ctx := context.Background()
	d := openTest(t, 90)

	id, err := d.CreateAPIKey(ctx, "server-1", "hash-1")
	if err != nil {
		t.Fatalf("create key: %v", err)
	}

	for _, c := range []string{"203.0.113.0/24", "10.0.0.0/8", "203.0.113.0/24"} {
		if err := d.AddAPIKeyCIDR(ctx, id, c); err != nil {
			t.Fatalf("add cidr %q: %v", c, err)
		}
	}

	byKey, err := d.ListAPIKeyCIDRsByKeyID(ctx)
	if err != nil {
		t.Fatalf("list by key id: %v", err)
	}
	if got := len(byKey[id]); got != 2 {
		t.Fatalf("expected 2 CIDRs for key, got %d (%v)", got, byKey[id])
	}

	hash, err := d.GetAPIKeyHash(ctx, id)
	if err != nil || hash != "hash-1" {
		t.Fatalf("GetAPIKeyHash = (%q, %v), want (hash-1, nil)", hash, err)
	}

	cidrs, err := d.ListCIDRsForKeyHash(ctx, "hash-1")
	if err != nil {
		t.Fatalf("list for hash: %v", err)
	}
	if len(cidrs) != 2 {
		t.Fatalf("expected 2 CIDRs for active key hash, got %d", len(cidrs))
	}

	if err := d.DisableAPIKey(ctx, id); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if cidrs, _ := d.ListCIDRsForKeyHash(ctx, "hash-1"); len(cidrs) != 0 {
		t.Fatalf("disabled key should contribute 0 CIDRs, got %d", len(cidrs))
	}
	if err := d.EnableAPIKey(ctx, id); err != nil {
		t.Fatalf("enable: %v", err)
	}

	if err := d.RemoveAPIKeyCIDR(ctx, id, "10.0.0.0/8"); err != nil {
		t.Fatalf("remove cidr: %v", err)
	}
	if cidrs, _ := d.ListCIDRsForKeyHash(ctx, "hash-1"); len(cidrs) != 1 || cidrs[0] != "203.0.113.0/24" {
		t.Fatalf("after remove got %v, want [203.0.113.0/24]", cidrs)
	}

	if err := d.DisableAPIKey(ctx, id); err != nil {
		t.Fatalf("disable before delete: %v", err)
	}
	if err := d.DeleteDisabledAPIKey(ctx, id); err != nil {
		t.Fatalf("delete key: %v", err)
	}
	byKey, err = d.ListAPIKeyCIDRsByKeyID(ctx)
	if err != nil {
		t.Fatalf("list after delete: %v", err)
	}
	if got := len(byKey[id]); got != 0 {
		t.Fatalf("expected CIDRs purged after key delete, got %d", got)
	}
}

func TestSaveIPRecordDedupes(t *testing.T) {
	ctx := context.Background()
	d := openTest(t, 90)
	mustAddEmails(t, d, "a@example.com")

	for i := 0; i < 3; i++ {
		mustSaveIP(t, d, "a@example.com", "203.0.113.5")
	}

	recs, err := d.ListIPRecords(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 record after repeated upserts, got %d", len(recs))
	}
	if recs[0].Expired {
		t.Fatalf("fresh record should be live, got expired")
	}
}

func TestRemoveIPRecordScopedToCombo(t *testing.T) {
	ctx := context.Background()
	d := openTest(t, 90)
	mustAddEmails(t, d, "a@example.com", "b@example.com")

	mustSaveIP(t, d, "a@example.com", "203.0.113.5")
	mustSaveIP(t, d, "b@example.com", "203.0.113.5")

	if err := d.RemoveIPRecord(ctx, "a@example.com", "203.0.113.5"); err != nil {
		t.Fatalf("remove: %v", err)
	}

	recs, err := d.ListIPRecords(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(recs) != 1 || recs[0].Email != "b@example.com" {
		t.Fatalf("expected only b's record to remain, got %+v", recs)
	}

	ips, err := d.GetActiveIPs(ctx)
	if err != nil {
		t.Fatalf("active: %v", err)
	}
	if len(ips) != 1 || ips[0] != "203.0.113.5" {
		t.Fatalf("expected IP still active via b, got %v", ips)
	}
}

func TestExpiryStatusAndNotification(t *testing.T) {
	ctx := context.Background()
	// A zero-day TTL makes any freshly-authorized record already expired
	// (authed_at <= now), which lets us exercise the expiry paths deterministically.
	d := openTest(t, 0)

	if err := d.AddAuthorizedEmail(ctx, "a@example.com"); err != nil {
		t.Fatalf("add email: %v", err)
	}
	mustSaveIP(t, d, "a@example.com", "203.0.113.5")

	rec, err := d.GetIPRecord(ctx, "a@example.com", "203.0.113.5")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if rec == nil || !rec.Expired {
		t.Fatalf("expected expired record, got %+v", rec)
	}

	ips, err := d.GetActiveIPs(ctx)
	if err != nil {
		t.Fatalf("active: %v", err)
	}
	if len(ips) != 0 {
		t.Fatalf("expected no active IPs, got %v", ips)
	}

	emails, err := d.ListExpiredUnnotifiedEmails(ctx)
	if err != nil {
		t.Fatalf("list expired: %v", err)
	}
	if len(emails) != 1 || emails[0] != "a@example.com" {
		t.Fatalf("expected a@example.com unnotified, got %v", emails)
	}

	if err := d.MarkExpiredNotifiedForEmail(ctx, "a@example.com"); err != nil {
		t.Fatalf("mark notified: %v", err)
	}

	emails, err = d.ListExpiredUnnotifiedEmails(ctx)
	if err != nil {
		t.Fatalf("list expired 2: %v", err)
	}
	if len(emails) != 0 {
		t.Fatalf("expected no unnotified emails after marking, got %v", emails)
	}

	mustSaveIP(t, d, "a@example.com", "203.0.113.5")
	emails, err = d.ListExpiredUnnotifiedEmails(ctx)
	if err != nil {
		t.Fatalf("list expired 3: %v", err)
	}
	if len(emails) != 1 {
		t.Fatalf("expected refresh to re-arm notification, got %v", emails)
	}
}

func TestExpiryNotificationSkipsUnauthorizedEmail(t *testing.T) {
	ctx := context.Background()
	d := openTest(t, 0) // fresh records are immediately expired

	if err := d.AddAuthorizedEmail(ctx, "a@example.com"); err != nil {
		t.Fatalf("add email: %v", err)
	}
	mustSaveIP(t, d, "a@example.com", "203.0.113.5")

	emails, err := d.ListExpiredUnnotifiedEmails(ctx)
	if err != nil {
		t.Fatalf("list expired: %v", err)
	}
	if len(emails) != 1 || emails[0] != "a@example.com" {
		t.Fatalf("expected authorized email to be notifiable, got %v", emails)
	}

	if err := d.RemoveAuthorizedEmail(ctx, "a@example.com"); err != nil {
		t.Fatalf("remove email: %v", err)
	}
	emails, err = d.ListExpiredUnnotifiedEmails(ctx)
	if err != nil {
		t.Fatalf("list expired 2: %v", err)
	}
	if len(emails) != 0 {
		t.Fatalf("expected removed email to be skipped, got %v", emails)
	}
}

func TestRemoveAuthorizedEmailPurgesIPs(t *testing.T) {
	ctx := context.Background()
	d := openTest(t, 90)

	for _, e := range []string{"a@example.com", "b@example.com"} {
		if err := d.AddAuthorizedEmail(ctx, e); err != nil {
			t.Fatalf("add email %s: %v", e, err)
		}
	}
	mustSaveIP(t, d, "a@example.com", "203.0.113.5")
	mustSaveIP(t, d, "b@example.com", "203.0.113.9")

	if err := d.RemoveAuthorizedEmail(ctx, "a@example.com"); err != nil {
		t.Fatalf("remove: %v", err)
	}

	recs, err := d.ListIPRecords(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(recs) != 1 || recs[0].Email != "b@example.com" {
		t.Fatalf("expected only b's record to remain, got %+v", recs)
	}

	ips, err := d.GetActiveIPs(ctx)
	if err != nil {
		t.Fatalf("active: %v", err)
	}
	if len(ips) != 1 || ips[0] != "203.0.113.9" {
		t.Fatalf("expected only b's IP active, got %v", ips)
	}
}

func TestGetIPRecordMissing(t *testing.T) {
	ctx := context.Background()
	d := openTest(t, 90)

	rec, err := d.GetIPRecord(ctx, "nobody@example.com", "203.0.113.9")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if rec != nil {
		t.Fatalf("expected nil for unknown combo, got %+v", rec)
	}
}

// Each case is a request that passed its checks before the admin's removal and
// writes after it.
func TestWritesAfterRemovalDoNotRestoreAccess(t *testing.T) {
	const a, b, ip = "a@example.com", "b@example.com", "203.0.113.7"
	removeEmail := func(d *DB, ctx context.Context) error { return d.RemoveAuthorizedEmail(ctx, a) }
	removeIP := func(d *DB, ctx context.Context) error { return d.RemoveIPRecord(ctx, a, ip) }

	for _, tc := range []struct {
		name   string
		remove func(*DB, context.Context) error
		write  func(*DB, context.Context, string, string) (bool, error)
	}{
		{"save after email removed", removeEmail, (*DB).SaveIPRecord},
		{"refresh after email removed", removeEmail, (*DB).RefreshIPRecord},
		{"refresh after IP removed", removeIP, (*DB).RefreshIPRecord},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			d := openTest(t, 90)
			mustAddEmails(t, d, a, b)
			mustSaveIP(t, d, a, ip)
			mustSaveIP(t, d, b, ip)

			if err := tc.remove(d, ctx); err != nil {
				t.Fatal(err)
			}
			if changed, err := tc.write(d, ctx, a, ip); err != nil || changed {
				t.Errorf("write = %v, %v; want no change", changed, err)
			}
			if ips, err := d.GetActiveIPs(ctx); err != nil || len(ips) != 1 {
				t.Errorf("active IPs = %v, %v; want the IP kept for the other user", ips, err)
			}

			if err := d.RemoveIPRecord(ctx, b, ip); err != nil {
				t.Fatal(err)
			}
			mustAddEmails(t, d, a) // adding the email back must not revive the IP
			if ips, err := d.GetActiveIPs(ctx); err != nil || len(ips) != 0 {
				t.Errorf("active IPs = %v, %v; want none", ips, err)
			}
		})
	}
}
