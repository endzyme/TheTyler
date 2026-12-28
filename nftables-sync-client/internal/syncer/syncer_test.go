package syncer

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	tylerv1 "github.com/endzyme/the-tyler/proto/gen/tyler/v1"

	"github.com/endzyme/the-tyler/nftables-sync-client/internal/config"
)

var errFake = errors.New("fake nft failure")

type call struct {
	method string
	ips    []string
	cidrs  []string
}

type fakeFirewall struct {
	mu    sync.Mutex
	cidrs []string
	calls []call
	// fail holds errors for upcoming calls, in order; nil once exhausted.
	fail []error
	// onEnsure runs before Ensure takes effect.
	onEnsure func()
}

func (f *fakeFirewall) record(method string, ips []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{method, ips, f.cidrs})
	if len(f.fail) == 0 {
		return nil
	}
	err := f.fail[0]
	f.fail = f.fail[1:]
	return err
}

func (f *fakeFirewall) EnsureStartup() error { return f.record("EnsureStartup", nil) }

func (f *fakeFirewall) Ensure(ips []string) error {
	if f.onEnsure != nil {
		f.onEnsure()
	}
	return f.record("Ensure", ips)
}

func (f *fakeFirewall) ApplySnapshot(ips []string) error { return f.record("ApplySnapshot", ips) }

func (f *fakeFirewall) SetServerCIDRs(cidrs []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cidrs = cidrs
}

func (f *fakeFirewall) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.method)
	}
	return out
}

func (f *fakeFirewall) last(t *testing.T) call {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("no firewall calls")
	}
	return f.calls[len(f.calls)-1]
}

func TestPeriodicEnsureRetriesNewListAfterFailedApply(t *testing.T) {
	for _, tc := range []struct {
		name string
		next []string
	}{
		{"one IP revoked", []string{"203.0.113.1"}},
		{"all IPs revoked", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw := &fakeFirewall{fail: []error{nil, errFake}}
			s := New(&config.Config{}, fw, "test")
			if err := s.applySnapshot([]string{"203.0.113.1", "203.0.113.2"}, nil, true); err != nil {
				t.Fatal(err)
			}
			if err := s.applySnapshot(tc.next, nil, false); err == nil {
				t.Fatal("apply error was swallowed")
			}

			s.ensure()
			if got := fw.last(t); got.method != "Ensure" || !slices.Equal(got.ips, tc.next) {
				t.Fatalf("periodic ensure did %+v, want Ensure(%v)", got, tc.next)
			}
		})
	}
}

func TestEmptyFirstSnapshotCountsAsSnapshot(t *testing.T) {
	fw := &fakeFirewall{}
	s := New(&config.Config{}, fw, "test")
	if err := s.applySnapshot(nil, nil, true); err != nil {
		t.Fatal(err)
	}
	s.ensure()
	if got, want := fw.methods(), []string{"Ensure", "Ensure"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestFailedEnsureNeverReinstallsRevokedCIDRs(t *testing.T) {
	narrow, wide := []string{"198.51.100.0/24"}, []string{"198.51.100.0/24", "192.0.2.0/24"}

	t.Run("revocation fails", func(t *testing.T) {
		fw := &fakeFirewall{fail: []error{nil, errFake, errFake}}
		s := New(&config.Config{}, fw, "test")
		_ = s.applySnapshot(nil, wide, true)
		_ = s.applySnapshot(nil, narrow, false)
		s.ensure()
		s.ensure()
		for _, c := range fw.calls[1:] {
			if c.method != "Ensure" || !slices.Equal(c.cidrs, narrow) {
				t.Fatalf("got %+v, want Ensure with CIDRs %v", c, narrow)
			}
		}
	})

	t.Run("grant fails and is then withdrawn", func(t *testing.T) {
		fw := &fakeFirewall{fail: []error{nil, errFake}}
		s := New(&config.Config{}, fw, "test")
		_ = s.applySnapshot(nil, narrow, true)
		_ = s.applySnapshot(nil, wide, false)
		_ = s.applySnapshot(nil, narrow, false)
		if got := fw.last(t); got.method != "Ensure" || !slices.Equal(got.cidrs, narrow) {
			t.Fatalf("got %+v, want Ensure with CIDRs %v", got, narrow)
		}
	})
}

func TestPeriodicEnsureCannotOverwriteNewerSnapshot(t *testing.T) {
	fw := &fakeFirewall{}
	s := New(&config.Config{}, fw, "test")
	if err := s.applySnapshot([]string{"203.0.113.1"}, nil, true); err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	fw.onEnsure = func() {
		close(entered)
		<-release
	}
	ensured, applied := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ensured)
		s.ensure()
	}()
	<-entered
	go func() {
		defer close(applied)
		_ = s.applySnapshot([]string{"203.0.113.2"}, nil, false)
	}()
	select {
	case <-applied:
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-ensured
	<-applied

	if got, want := fw.last(t).ips, []string{"203.0.113.2"}; !slices.Equal(got, want) {
		t.Fatalf("last list applied = %v, want %v", got, want)
	}
}

func TestStartupEnsureRetriedUntilSnapshot(t *testing.T) {
	fw := &fakeFirewall{fail: []error{errFake}}
	s := New(&config.Config{}, fw, "test")
	s.ensure()
	s.ensure()
	if err := s.applySnapshot(nil, nil, true); err != nil {
		t.Fatal(err)
	}
	s.ensure()
	if got, want := fw.methods(), []string{"EnsureStartup", "EnsureStartup", "Ensure", "Ensure"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

// fakeServer runs handle for each Subscribe call, numbered from 0.
type fakeServer struct {
	tylerv1.UnimplementedAllowlistServiceServer
	mu     sync.Mutex
	n      int
	handle func(n int, stream tylerv1.AllowlistService_SubscribeServer) error
}

func (f *fakeServer) Subscribe(_ *tylerv1.SubscribeRequest, stream tylerv1.AllowlistService_SubscribeServer) error {
	f.mu.Lock()
	n := f.n
	f.n++
	f.mu.Unlock()
	return f.handle(n, stream)
}

func startServer(t *testing.T, handle func(int, tylerv1.AllowlistService_SubscribeServer) error) *config.Config {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	tylerv1.RegisterAllowlistServiceServer(srv, &fakeServer{handle: handle})
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	return &config.Config{
		GRPCServer:            lis.Addr().String(),
		DevAllowInsecureGRPC:  true,
		EnsureIntervalSeconds: 3600,
	}
}

func TestFailedApplyMakesNextSnapshotFullEnsure(t *testing.T) {
	cfg := startServer(t, func(_ int, stream tylerv1.AllowlistService_SubscribeServer) error {
		for range 4 {
			if err := stream.Send(&tylerv1.AllowlistSnapshot{}); err != nil {
				return err
			}
		}
		return nil
	})
	fw := &fakeFirewall{fail: []error{nil, errFake}}
	gotSnapshot, err := New(cfg, fw, "test").runOnce(t.Context())
	if !gotSnapshot || err == nil {
		t.Fatalf("runOnce = %v, %v; want true and a stream error", gotSnapshot, err)
	}
	if got, want := fw.methods(), []string{"Ensure", "ApplySnapshot", "Ensure", "ApplySnapshot"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestRunConnectsWhenStartupEnsureFails(t *testing.T) {
	subscribed := make(chan struct{}, 1)
	cfg := startServer(t, func(_ int, stream tylerv1.AllowlistService_SubscribeServer) error {
		subscribed <- struct{}{}
		<-stream.Context().Done()
		return nil
	})
	fw := &fakeFirewall{fail: []error{errFake}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- New(cfg, fw, "test").Run(ctx) }()

	select {
	case <-subscribed:
	case <-time.After(10 * time.Second):
		t.Error("never connected")
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(fw.methods()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if got, want := fw.methods(), []string{"EnsureStartup"}; !slices.Equal(got, want) {
		t.Errorf("calls = %v, want %v", got, want)
	}
}

type retryLog chan string

var retryPattern = regexp.MustCompile(`retrying in (\S+)`)

func (c retryLog) Write(p []byte) (int, error) {
	if m := retryPattern.FindSubmatch(p); m != nil {
		c <- string(m[1])
	}
	return len(p), nil
}

func TestBackoffResetsAfterSnapshot(t *testing.T) {
	cfg := startServer(t, func(n int, stream tylerv1.AllowlistService_SubscribeServer) error {
		if n == 1 {
			return stream.Send(&tylerv1.AllowlistSnapshot{})
		}
		return nil
	})
	retries := make(retryLog, 100)
	log.SetOutput(retries)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- New(cfg, &fakeFirewall{}, "test").Run(ctx) }()

	// Only the second connection delivers a snapshot, so only it resets.
	for i, want := range []string{"1s", "1s", "2s"} {
		select {
		case got := <-retries:
			if got != want {
				t.Errorf("retry %d waited %s, want %s", i, got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no retry %d", i)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
