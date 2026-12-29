package access

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/endzyme/the-tyler/web-app/internal/db"
)

const (
	user = "a@example.com"
	ip   = "203.0.113.7"
)

func newService(t *testing.T, ttlDays int) *Service {
	t.Helper()
	database, err := db.Open("file:"+filepath.Join(t.TempDir(), "app.db"), ttlDays)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return New(database, "salt")
}

func signaled(c *Client) bool {
	select {
	case <-c.Changed():
		return true
	default:
		return false
	}
}

func TestChangesSignalTheClientsTheyAffect(t *testing.T) {
	const network = "198.51.100.0/24"
	for _, tc := range []struct {
		name               string
		change             func(ctx context.Context, s *Service, keyID int64) error
		wantOwn, wantOther bool
	}{
		{"authorize IP", func(ctx context.Context, s *Service, _ int64) error {
			_, err := s.AuthorizeIP(ctx, user, ip)
			return err
		}, true, true},
		{"remove IP", func(ctx context.Context, s *Service, _ int64) error {
			return s.RemoveIP(ctx, user, ip)
		}, true, true},
		{"remove email", func(ctx context.Context, s *Service, _ int64) error {
			return s.RemoveEmail(ctx, user)
		}, true, true},
		{"expire IPs", func(ctx context.Context, s *Service, _ int64) error {
			s.expireIPs(ctx, nil, "")
			return nil
		}, true, true},
		{"add key network", func(ctx context.Context, s *Service, id int64) error {
			return s.AddKeyNetwork(ctx, id, network)
		}, true, false},
		{"remove key network", func(ctx context.Context, s *Service, id int64) error {
			return s.RemoveKeyNetwork(ctx, id, network)
		}, true, false},
		{"disable key", func(ctx context.Context, s *Service, id int64) error {
			return s.DisableKey(ctx, id)
		}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := newService(t, 90)
			if err := s.AddEmail(ctx, user); err != nil {
				t.Fatal(err)
			}
			connect := func(name string) (int64, *Client) {
				id, key, err := s.CreateKey(ctx, name)
				if err != nil {
					t.Fatal(err)
				}
				hash, err := s.AuthenticateKey(ctx, key)
				if err != nil {
					t.Fatal(err)
				}
				return id, s.Connect(hash, "192.0.2.1", "test")
			}
			id, own := connect("own")
			_, other := connect("other")

			if err := tc.change(ctx, s, id); err != nil {
				t.Fatal(err)
			}
			if got := signaled(own); got != tc.wantOwn {
				t.Errorf("client using the key signaled = %v, want %v", got, tc.wantOwn)
			}
			if got := signaled(other); got != tc.wantOther {
				t.Errorf("client using another key signaled = %v, want %v", got, tc.wantOther)
			}
		})
	}
}

func TestAuthorizeIPRequiresAnAuthorizedEmail(t *testing.T) {
	ctx := t.Context()
	s := newService(t, 90)
	client := s.Connect("hash", "192.0.2.1", "test")

	if _, err := s.AuthorizeIP(ctx, user, ip); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("err = %v, want ErrNotAuthorized", err)
	}
	if signaled(client) {
		t.Error("refused request signaled clients")
	}
	snap, err := client.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.IPs) != 0 {
		t.Errorf("refused IP is allowed: %v", snap.IPs)
	}
}

func TestVisitFromReportsStatus(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ttlDays int
		add     bool
		want    IPStatus
	}{
		{"never authorized", 90, false, IPUnknown},
		{"live", 90, true, IPLive},
		{"past its TTL", 0, true, IPExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := newService(t, tc.ttlDays)
			if err := s.AddEmail(ctx, user); err != nil {
				t.Fatal(err)
			}
			if tc.add {
				if existed, err := s.AuthorizeIP(ctx, user, ip); err != nil || existed {
					t.Fatalf("AuthorizeIP = %v, %v; want a new record", existed, err)
				}
			}
			got, err := s.VisitFrom(ctx, user, ip)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("status = %v, want %v", got, tc.want)
			}
		})
	}
}

// Older versions could leave an IP behind when its email was removed.
func TestLeftoverIPOfARemovedEmailIsNotAllowed(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "app.db")
	database, err := db.Open("file:"+path, 90)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	s := New(database, "salt")
	if err := s.AddEmail(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeIP(ctx, user, ip); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`DELETE FROM authorized_emails`); err != nil {
		t.Fatal(err)
	}

	snap, err := s.Connect("hash", "192.0.2.1", "test").Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.IPs) != 0 {
		t.Errorf("allowed IPs = %v, want none", snap.IPs)
	}
	if got, err := s.VisitFrom(ctx, user, ip); err != nil || got != IPUnknown {
		t.Errorf("VisitFrom = %v, %v; want IPUnknown", got, err)
	}
}

func TestAuthenticateKey(t *testing.T) {
	ctx := t.Context()
	s := newService(t, 90)
	id, key, err := s.CreateKey(ctx, "server")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateKey(ctx, "wrong"); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("wrong key: err = %v, want ErrInvalidKey", err)
	}
	if err := s.DisableKey(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateKey(ctx, key); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("disabled key: err = %v, want ErrInvalidKey", err)
	}
	if err := s.EnableKey(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateKey(ctx, key); err != nil {
		t.Errorf("enabled key: %v", err)
	}
}

func TestAddKeyNetworkChecksItsInput(t *testing.T) {
	ctx := t.Context()
	s := newService(t, 90)
	id, key, err := s.CreateKey(ctx, "server")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddKeyNetwork(ctx, id, "0.0.0.0/0"); !errors.Is(err, ErrInvalidNetwork) {
		t.Errorf("default route: err = %v, want ErrInvalidNetwork", err)
	}
	if err := s.AddKeyNetwork(ctx, id+1, "198.51.100.0/24"); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("missing key: err = %v, want ErrUnknownKey", err)
	}
	if err := s.AddKeyNetwork(ctx, id, "198.51.100.9/24"); err != nil {
		t.Fatal(err)
	}
	hash, err := s.AuthenticateKey(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.Connect(hash, "192.0.2.1", "test").Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"198.51.100.0/24"}; !slices.Equal(snap.CIDRs, want) {
		t.Errorf("CIDRs = %v, want %v", snap.CIDRs, want)
	}
}
