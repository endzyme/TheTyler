// Package syncer implements the gRPC subscription loop that connects to the
// web app. It leaves existing nftables rules intact on any error (fail-open).
package syncer

import (
	"context"
	"fmt"
	"io"
	"log"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	tylerv1 "github.com/endzyme/the-tyler/proto/gen/tyler/v1"

	"github.com/endzyme/the-tyler/nftables-sync-client/internal/config"
	"github.com/endzyme/the-tyler/nftables-sync-client/internal/nft"
)

type bearerToken struct {
	token      string
	requireTLS bool
}

func (b bearerToken) GetRequestMetadata(_ context.Context, _ ...string) (map[string]string, error) {
	return map[string]string{
		"authorization": "Bearer " + b.token,
	}, nil
}

func (b bearerToken) RequireTransportSecurity() bool { return b.requireTLS }

type firewall interface {
	EnsureStartup() error
	Ensure(ips []string) error
	ApplySnapshot(ips []string) error
	SetServerCIDRs(cidrs []string)
}

var _ firewall = (*nft.Manager)(nil)

type Syncer struct {
	cfg     *config.Config
	fw      firewall
	version string

	// mu is held while applying, not just while reading or writing the fields
	// below, so an older list can never be applied after a newer one.
	mu sync.Mutex
	// haveSnapshot is separate because an empty snapshot decodes to nil lastIPs.
	haveSnapshot bool
	lastIPs      []string
	lastCIDRs    []string
}

func New(cfg *config.Config, fw firewall, version string) *Syncer {
	return &Syncer{
		cfg:     cfg,
		fw:      fw,
		version: version,
	}
}

func (s *Syncer) Run(ctx context.Context) error {
	go s.periodicEnsure(ctx)

	const minBackoff = time.Second
	const maxBackoff = 60 * time.Second
	backoff := minBackoff

	for {
		if ctx.Err() != nil {
			return nil
		}

		log.Printf("[syncer] connecting to %s", s.cfg.GRPCServer)
		gotSnapshot, err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if status.Code(err) == codes.Unauthenticated {
			log.Printf("[syncer] authentication failed (API key revoked/invalid); stopping automatic retries")
			return fmt.Errorf("authentication failed: %w", err)
		}
		if gotSnapshot {
			backoff = minBackoff
		}
		log.Printf("[syncer] stream error: %v; retrying in %s", err, backoff)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (s *Syncer) runOnce(ctx context.Context) (gotSnapshot bool, err error) {
	transportCreds := credentials.TransportCredentials(credentials.NewClientTLSFromCert(nil, ""))
	requireTLS := true
	if s.cfg.DevAllowInsecureGRPC {
		transportCreds = insecure.NewCredentials()
		requireTLS = false
		log.Printf("[syncer] DEV_ALLOW_INSECURE_GRPC=true: using plaintext gRPC (dev only)")
	}

	conn, err := grpc.NewClient(
		s.cfg.GRPCServer,
		grpc.WithTransportCredentials(transportCreds),
		grpc.WithPerRPCCredentials(bearerToken{token: s.cfg.APIKey, requireTLS: requireTLS}),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second,
			Timeout:             10 * time.Second,
			PermitWithoutStream: true,
		}),
	)
	if err != nil {
		log.Printf("[syncer] dial failed: server=%s err=%v", s.cfg.GRPCServer, err)
		return false, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	client := tylerv1.NewAllowlistServiceClient(conn)

	stream, err := client.Subscribe(ctx, &tylerv1.SubscribeRequest{ClientVersion: s.version})
	if err != nil {
		if status.Code(err) == codes.Unauthenticated {
			return false, err
		}
		log.Printf("[syncer] subscribe failed: server=%s err=%v", s.cfg.GRPCServer, err)
		return false, fmt.Errorf("subscribe: %w", err)
	}

	log.Printf("[syncer] connected; waiting for snapshots")

	// Rules may have drifted while disconnected, so the first snapshot on each
	// stream gets a full Ensure.
	needsEnsure := true
	for {
		snapshot, err := stream.Recv()
		if err == io.EOF {
			log.Printf("[syncer] stream closed by server")
			return gotSnapshot, fmt.Errorf("stream closed by server")
		}
		if err != nil {
			if status.Code(err) == codes.Unauthenticated {
				return gotSnapshot, err
			}
			log.Printf("[syncer] recv failed: %v", err)
			return gotSnapshot, fmt.Errorf("recv: %w", err)
		}
		gotSnapshot = true

		ips := snapshot.GetIps()
		cidrs := snapshot.GetCidrs()
		log.Printf("[syncer] received snapshot: %d IPs, %d operator CIDRs (generated_at=%s)",
			len(ips), len(cidrs), snapshot.GetGeneratedAt().AsTime().Format(time.RFC3339))

		err = s.applySnapshot(ips, cidrs, needsEnsure)
		if err != nil {
			log.Printf("[syncer] apply snapshot failed: %v", err)
		}
		needsEnsure = err != nil
	}
}

// applySnapshot records the snapshot as the desired state before applying it, so
// that after a failure the periodic ensure retries this list, not the previous
// one.
func (s *Syncer) applySnapshot(ips, cidrs []string, needsEnsure bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.haveSnapshot = true
	s.lastIPs = ips

	// Operator CIDRs decide which accept rules exist, so a change needs a full
	// Ensure rather than the IP-only ApplySnapshot.
	if !slices.Equal(cidrs, s.lastCIDRs) {
		s.lastCIDRs = cidrs
		s.fw.SetServerCIDRs(cidrs)
		needsEnsure = true
	}

	if needsEnsure {
		return s.fw.Ensure(ips)
	}
	return s.fw.ApplySnapshot(ips)
}

func (s *Syncer) periodicEnsure(ctx context.Context) {
	s.ensure()

	interval := time.Duration(s.cfg.EnsureIntervalSeconds) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.ensure()
		}
	}
}

func (s *Syncer) ensure() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.haveSnapshot {
		log.Printf("[syncer] no snapshot yet: checking that nftables rules exist")
		if err := s.fw.EnsureStartup(); err != nil {
			log.Printf("[syncer] startup ensure failed: %v; retrying every %ds until a snapshot arrives", err, s.cfg.EnsureIntervalSeconds)
		}
		return
	}

	log.Printf("[syncer] periodic ensure: verifying nftables structure")
	if err := s.fw.Ensure(s.lastIPs); err != nil {
		log.Printf("[syncer] periodic ensure failed: %v", err)
	}
}

var _ credentials.PerRPCCredentials = bearerToken{}
