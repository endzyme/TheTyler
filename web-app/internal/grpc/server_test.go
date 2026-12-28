package grpc_test

import (
	"context"
	"database/sql"
	"io"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	tylerv1 "github.com/endzyme/the-tyler/proto/gen/tyler/v1"
	"github.com/endzyme/the-tyler/web-app/internal/access"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	internalgrpc "github.com/endzyme/the-tyler/web-app/internal/grpc"
	"github.com/endzyme/the-tyler/web-app/internal/grpctest"
)

const (
	testTimeout = 5 * time.Second
	cidr        = "203.0.113.0/24"
	user        = "a@example.com"
	userIP      = "198.51.100.1"
)

// heldStream blocks every send until the test releases it, which stands in for
// a client that has stopped reading.
type heldStream struct {
	grpc.ServerStream
	ctx     context.Context
	sending chan *tylerv1.AllowlistSnapshot
	release chan struct{}
}

func (s *heldStream) Context() context.Context { return s.ctx }
func (s *heldStream) RecvMsg(any) error        { return nil }

func (s *heldStream) SendMsg(m any) error {
	select {
	case s.sending <- m.(*tylerv1.AllowlistSnapshot):
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
	select {
	case <-s.release:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

type fixture struct {
	t      *testing.T
	path   string
	access *access.Service
	srv    *internalgrpc.Server
	keyID  int64
	stream *heldStream
	done   chan error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.db")
	database, err := db.Open("file:"+path, 90)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	accessSvc := access.New(database, "salt")
	f := &fixture{t: t, path: path, access: accessSvc, srv: internalgrpc.NewServer(accessSvc)}
	f.keyID = grpctest.CreateKey(t, database, "key")
	f.must(accessSvc.AddKeyNetwork(t.Context(), f.keyID, cidr))
	f.must(accessSvc.AddEmail(t.Context(), user))
	return f
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

// connect runs afterAuth once the key is accepted but before Subscribe starts.
func (f *fixture) connect(afterAuth func()) {
	ctx, cancel := context.WithCancel(metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("authorization", "Bearer key")))
	f.stream = &heldStream{
		ctx:     ctx,
		sending: make(chan *tylerv1.AllowlistSnapshot),
		release: make(chan struct{}),
	}
	f.done = make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		f.done <- f.srv.APIKeyInterceptor()(f.srv, f.stream, &grpc.StreamServerInfo{},
			func(srv any, ss grpc.ServerStream) error {
				afterAuth()
				return tylerv1.AllowlistService_ServiceDesc.Streams[0].Handler(srv, ss)
			})
	}()
	f.t.Cleanup(func() {
		cancel()
		<-exited
	})
}

// next returns the snapshot being sent; the send stays blocked until release.
func (f *fixture) next() *tylerv1.AllowlistSnapshot {
	f.t.Helper()
	select {
	case snap := <-f.stream.sending:
		return snap
	case err := <-f.done:
		f.t.Fatalf("stream ended instead of sending: %v", err)
	case <-time.After(testTimeout):
		f.t.Fatal("no snapshot was sent")
	}
	return nil
}

func (f *fixture) release() { f.stream.release <- struct{}{} }

func (f *fixture) authorizeIP() {
	f.t.Helper()
	_, err := f.access.AuthorizeIP(context.Background(), user, userIP)
	f.must(err)
}

func (f *fixture) disableKey() {
	f.t.Helper()
	f.must(f.access.DisableKey(context.Background(), f.keyID))
}

func (f *fixture) wantFinalSnapshotThenClose() {
	f.t.Helper()
	if got := f.next().GetCidrs(); len(got) != 0 {
		f.t.Fatalf("disabled key's CIDRs still pushed: %v", got)
	}
	f.release()
	select {
	case err := <-f.done:
		f.must(err)
	case <-f.stream.sending:
		f.t.Fatal("snapshot sent after the final one")
	case <-time.After(testTimeout):
		f.t.Fatal("stream still open after its key was disabled")
	}
	if got := f.access.ConnectedClients(); len(got) != 0 {
		f.t.Fatalf("subscriber still registered: %v", got)
	}
}

func TestChangeDuringConnectionIsDelivered(t *testing.T) {
	f := newFixture(t)
	f.connect(func() {})
	f.next()
	f.authorizeIP()
	f.release()

	if got := f.next().GetIps(); !slices.Equal(got, []string{userIP}) {
		t.Fatalf("IPs = %v, want the address added during connection", got)
	}
}

func TestStalledClientEndsUpWithLatestState(t *testing.T) {
	f := newFixture(t)
	f.authorizeIP()
	f.connect(func() {})
	f.next()

	for range 10 {
		f.authorizeIP()
	}
	f.must(f.access.RemoveIP(t.Context(), user, userIP))

	for {
		f.release()
		if len(f.next().GetIps()) == 0 {
			return
		}
	}
}

func TestDisableKeyWithPendingSignalSendsFinalSnapshot(t *testing.T) {
	f := newFixture(t)
	f.connect(func() {})
	f.next()

	for range 10 {
		f.authorizeIP()
	}
	f.disableKey()
	f.release()

	f.wantFinalSnapshotThenClose()
}

func TestKeyDisabledDuringConnection(t *testing.T) {
	t.Run("before registration", func(t *testing.T) {
		f := newFixture(t)
		f.connect(func() {
			if err := f.access.DisableKey(context.Background(), f.keyID); err != nil {
				t.Error(err)
			}
		})
		f.wantFinalSnapshotThenClose()
	})
	t.Run("during first send", func(t *testing.T) {
		f := newFixture(t)
		f.connect(func() {})
		f.next()
		f.disableKey()
		f.release()
		f.wantFinalSnapshotThenClose()
	})
}

type logWatcher struct {
	substr string
	seen   chan struct{}
}

func (w logWatcher) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.substr) {
		select {
		case w.seen <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

func TestDatabaseErrorDelaysRevocationInsteadOfLosingIt(t *testing.T) {
	f := newFixture(t)
	raw, err := sql.Open("sqlite", "file:"+f.path+"?_pragma=busy_timeout(5000)")
	f.must(err)
	defer raw.Close()
	failed := logWatcher{"build snapshot failed", make(chan struct{}, 1)}
	original := log.Writer()
	log.SetOutput(io.MultiWriter(original, failed))
	defer log.SetOutput(original)

	f.connect(func() {})
	f.next()
	_, err = raw.Exec(`ALTER TABLE api_key_cidrs RENAME TO broken`)
	f.must(err)
	f.disableKey()
	f.release()

	select {
	case <-failed.seen:
	case snap := <-f.stream.sending:
		t.Fatalf("snapshot sent despite database error: %v", snap)
	case <-time.After(testTimeout):
		t.Fatal("snapshot build did not fail")
	}
	_, err = raw.Exec(`ALTER TABLE broken RENAME TO api_key_cidrs`)
	f.must(err)

	f.wantFinalSnapshotThenClose()
}

func TestShutdownEndsIdleStream(t *testing.T) {
	f := newFixture(t)
	f.connect(func() {})
	f.next()
	f.release()
	f.srv.Shutdown()
	select {
	case err := <-f.done:
		f.must(err)
	case <-time.After(testTimeout):
		t.Fatal("stream still open after shutdown")
	}
}
