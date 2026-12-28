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

type Syncer struct {
	cfg       *config.Config
	nft       *nft.Manager
	version   string
	lastMu    sync.Mutex
	lastIPs   []string // last received user IPs, nil until first message
	lastCIDRs []string
}

func New(cfg *config.Config, nftMgr *nft.Manager, version string) *Syncer {
	return &Syncer{
		cfg:     cfg,
		nft:     nftMgr,
		version: version,
	}
}

func (s *Syncer) Run(ctx context.Context) error {
	go s.periodicEnsure(ctx)

	backoff := time.Second
	const maxBackoff = 60 * time.Second

	for {
		if ctx.Err() != nil {
			return nil
		}

		log.Printf("[syncer] connecting to %s", s.cfg.GRPCServer)
		err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			backoff = time.Second
			continue
		}
		if status.Code(err) == codes.Unauthenticated {
			log.Printf("[syncer] authentication failed (API key revoked/invalid); stopping automatic retries")
			return fmt.Errorf("authentication failed: %w", err)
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

func (s *Syncer) runOnce(ctx context.Context) error {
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
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	client := tylerv1.NewAllowlistServiceClient(conn)

	stream, err := client.Subscribe(ctx, &tylerv1.SubscribeRequest{ClientVersion: s.version})
	if err != nil {
		if status.Code(err) == codes.Unauthenticated {
			return err
		}
		log.Printf("[syncer] subscribe failed: server=%s err=%v", s.cfg.GRPCServer, err)
		return fmt.Errorf("subscribe: %w", err)
	}

	log.Printf("[syncer] connected; waiting for snapshots")

	// If this is the first-ever connect (no snapshot yet), defer all nftables
	// sync work until the first snapshot arrives so we never apply an empty
	// snapshot implicitly.
	s.lastMu.Lock()
	last := s.lastIPs
	s.lastMu.Unlock()

	needsEnsure := true
	if last != nil {
		if err := s.nft.Ensure(last); err != nil {
			log.Printf("[syncer] ensure on connect failed: %v", err)
		} else {
			needsEnsure = false
		}
	} else {
		log.Printf("[syncer] no prior snapshot; waiting for first snapshot before nftables sync")
	}

	for {
		snapshot, err := stream.Recv()
		if err == io.EOF {
			log.Printf("[syncer] stream closed by server")
			return fmt.Errorf("stream closed by server")
		}
		if err != nil {
			if status.Code(err) == codes.Unauthenticated {
				return err
			}
			log.Printf("[syncer] recv failed: %v", err)
			return fmt.Errorf("recv: %w", err)
		}

		ips := snapshot.GetIps()
		cidrs := snapshot.GetCidrs()
		log.Printf("[syncer] received snapshot: %d IPs, %d operator CIDRs (generated_at=%s)",
			len(ips), len(cidrs), snapshot.GetGeneratedAt().AsTime().Format(time.RFC3339))

		// Operator CIDRs feed the static "always-allowed" sets, whose presence
		// also drives accept-rule structure. When they change we must run a full
		// Ensure (not the fast IP-only ApplySnapshot) so the chain rules and set
		// membership are rebuilt for the merged config+server list.
		//
		// lastCIDRs tracks what the manager currently holds, and is therefore
		// updated together with SetServerCIDRs rather than after a successful
		// Ensure. Recording it only on success would desync the two: a failed
		// Ensure would leave the manager holding the new set while lastCIDRs
		// still named the old one, so a snapshot reverting to the old value
		// would compare equal, skip SetServerCIDRs, and let the retried Ensure
		// install CIDRs the operator had already revoked.
		s.lastMu.Lock()
		cidrsChanged := !slices.Equal(cidrs, s.lastCIDRs)
		if cidrsChanged {
			s.lastCIDRs = cidrs
		}
		s.lastMu.Unlock()
		if cidrsChanged {
			s.nft.SetServerCIDRs(cidrs)
			needsEnsure = true
		}

		if needsEnsure {
			if err := s.nft.Ensure(ips); err != nil {
				log.Printf("[syncer] ensure failed: %v", err)
				continue
			}
			needsEnsure = false
		} else if err := s.nft.ApplySnapshot(ips); err != nil {
			log.Printf("[syncer] apply snapshot failed: %v", err)
			// Retry full ensure on next snapshot in case structure drifted.
			needsEnsure = true
			continue
		}

		s.lastMu.Lock()
		s.lastIPs = ips
		s.lastMu.Unlock()
	}
}

func (s *Syncer) periodicEnsure(ctx context.Context) {
	interval := time.Duration(s.cfg.EnsureIntervalSeconds) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.lastMu.Lock()
			ips := s.lastIPs
			s.lastMu.Unlock()

			if ips == nil {
				log.Printf("[syncer] periodic ensure: no snapshot yet, skipping")
				continue
			}

			log.Printf("[syncer] periodic ensure: verifying nftables structure")
			if err := s.nft.Ensure(ips); err != nil {
				log.Printf("[syncer] periodic ensure failed: %v", err)
			}
		}
	}
}

var _ credentials.PerRPCCredentials = bearerToken{}
