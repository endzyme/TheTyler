package grpc

import (
	"context"
	"crypto/sha256"
	"log"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	tylerv1 "github.com/endzyme/the-tyler/proto/gen/tyler/v1"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	"golang.org/x/crypto/bcrypt"
)

type contextKey string

const apiKeyHashContextKey contextKey = "grpc_api_key_hash"

const (
	snapshotBuildTimeout = 5 * time.Second
	snapshotRetryDelay   = time.Second
)

type subscriber struct {
	// Holds at most one pending signal. The snapshot is read from the database
	// after the signal is taken, so one signal covers any number of changes.
	changed     chan struct{}
	keyHash     string
	client      string
	version     string
	connectedAt time.Time
}

type ClientConn struct {
	IP          string
	Version     string
	ConnectedAt time.Time
}

type wrappedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedServerStream) Context() context.Context {
	return w.ctx
}

type Server struct {
	tylerv1.UnimplementedAllowlistServiceServer
	db           *db.DB
	apiKeySalt   string
	mu           sync.RWMutex
	subscribers  map[uint64]*subscriber
	nextID       uint64
	shutdownCh   chan struct{}
	shutdownOnce sync.Once
}

func NewServer(database *db.DB, apiKeySalt string) *Server {
	return &Server{
		db:          database,
		apiKeySalt:  apiKeySalt,
		subscribers: make(map[uint64]*subscriber),
		shutdownCh:  make(chan struct{}),
	}
}

func (s *Server) Subscribe(req *tylerv1.SubscribeRequest, stream tylerv1.AllowlistService_SubscribeServer) error {
	ctx := stream.Context()
	keyHash, _ := apiKeyHashFromContext(ctx)

	client := clientIP(ctx)
	sub := &subscriber{
		changed:     make(chan struct{}, 1),
		keyHash:     keyHash,
		client:      client,
		version:     req.GetClientVersion(),
		connectedAt: time.Now().UTC(),
	}

	// Must precede the first snapshot, or a change made in between is missed.
	s.mu.Lock()
	id := s.nextID
	s.nextID++
	s.subscribers[id] = sub
	s.mu.Unlock()
	log.Printf("grpc: subscriber registered: id=%d method=%s client=%s", id, "/tyler.v1.AllowlistService/Subscribe", client)

	defer func() {
		s.mu.Lock()
		delete(s.subscribers, id)
		s.mu.Unlock()
		log.Printf("grpc: subscriber removed: id=%d client=%s", id, client)
	}()

	for {
		var retry <-chan time.Time
		snap, keyActive, err := s.buildSnapshot(ctx, keyHash)
		if err != nil {
			// Retry on the open stream: a client whose key was just disabled
			// could not reconnect to learn that its CIDRs are gone.
			log.Printf("grpc: subscribe: build snapshot failed, will retry: client=%s err=%v", client, err)
			retry = time.After(snapshotRetryDelay)
		} else {
			if err := stream.Send(snap); err != nil {
				log.Printf("grpc: subscribe: stream send failed: client=%s err=%v", client, err)
				return err
			}
			if !keyActive {
				log.Printf("grpc: closing stream with revoked key: id=%d client=%s", id, client)
				return nil
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-s.shutdownCh:
			return nil
		case <-sub.changed:
		case <-retry:
		}
	}
}

func (s *Server) Shutdown() {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
}

// NotifyAll makes every stream send a fresh snapshot. It never blocks. Call it
// after the change is committed.
func (s *Server) NotifyAll() { s.notify("") }

// NotifyKeyHash is NotifyAll for one key's streams. If the key is no longer
// active, each stream closes after sending a last snapshot without its CIDRs.
func (s *Server) NotifyKeyHash(keyHash string) {
	if keyHash == "" {
		return
	}
	s.notify(keyHash)
}

func (s *Server) notify(keyHash string) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, sub := range s.subscribers {
		if keyHash != "" && sub.keyHash != keyHash {
			continue
		}
		select {
		case sub.changed <- struct{}{}:
		default:
		}
	}
}

func (s *Server) ConnectedSubscriberCountsByKeyHash() map[string]int {
	counts := map[string]int{}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, sub := range s.subscribers {
		if sub == nil || sub.keyHash == "" {
			continue
		}
		counts[sub.keyHash]++
	}

	return counts
}

func (s *Server) ConnectedClientsByKeyHash() map[string][]ClientConn {
	out := map[string][]ClientConn{}

	s.mu.RLock()
	for _, sub := range s.subscribers {
		if sub == nil || sub.keyHash == "" {
			continue
		}
		out[sub.keyHash] = append(out[sub.keyHash], ClientConn{
			IP:          sub.client,
			Version:     sub.version,
			ConnectedAt: sub.connectedAt,
		})
	}
	s.mu.RUnlock()

	for _, conns := range out {
		sort.Slice(conns, func(i, j int) bool {
			if !conns[i].ConnectedAt.Equal(conns[j].ConnectedAt) {
				return conns[i].ConnectedAt.Before(conns[j].ConnectedAt)
			}
			return conns[i].IP < conns[j].IP
		})
	}

	return out
}

// An empty list tells the client to remove those networks from its firewall, so
// any query error must fail the whole snapshot.
func (s *Server) buildSnapshot(ctx context.Context, keyHash string) (snap *tylerv1.AllowlistSnapshot, keyActive bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, snapshotBuildTimeout)
	defer cancel()

	// Must precede the CIDR query, which returns none for a disabled key. In the
	// other order a key disabled in between would get its CIDRs, then a close.
	activeHashes, err := s.db.ListActiveKeyHashes(ctx)
	if err != nil {
		return nil, false, err
	}
	ips, err := s.db.GetActiveIPs(ctx)
	if err != nil {
		return nil, false, err
	}
	cidrs, err := s.db.ListCIDRsForKeyHash(ctx, keyHash)
	if err != nil {
		return nil, false, err
	}

	return &tylerv1.AllowlistSnapshot{
		Ips:         ips,
		Cidrs:       cidrs,
		GeneratedAt: timestamppb.New(time.Now().UTC()),
	}, slices.Contains(activeHashes, keyHash), nil
}

func (s *Server) APIKeyInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		start := time.Now()
		client := clientIP(ss.Context())
		log.Printf("grpc: stream call started: method=%s client=%s", info.FullMethod, client)

		keyHash, err := s.validateAPIKeyAndHash(ss.Context())
		if err != nil {
			log.Printf("grpc: auth failed: method=%s client=%s err=%v", info.FullMethod, client, err)
			return err
		}

		wrapped := &wrappedServerStream{
			ServerStream: ss,
			ctx:          context.WithValue(ss.Context(), apiKeyHashContextKey, keyHash),
		}
		if err := s.db.MarkAPIKeyActivityByHash(ss.Context(), keyHash); err != nil {
			log.Printf("grpc: mark activity failed: method=%s client=%s err=%v", info.FullMethod, client, err)
		}

		log.Printf("grpc: auth ok: method=%s client=%s", info.FullMethod, client)
		err = handler(srv, wrapped)
		if err != nil {
			log.Printf("grpc: stream call failed: method=%s client=%s duration=%s err=%v", info.FullMethod, client, time.Since(start), err)
			return err
		}

		log.Printf("grpc: stream call completed: method=%s client=%s duration=%s", info.FullMethod, client, time.Since(start))
		return nil
	}
}

func (s *Server) APIKeyUnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		client := clientIP(ctx)
		log.Printf("grpc: unary call started: method=%s client=%s", info.FullMethod, client)

		keyHash, err := s.validateAPIKeyAndHash(ctx)
		if err != nil {
			log.Printf("grpc: auth failed: method=%s client=%s err=%v", info.FullMethod, client, err)
			return nil, err
		}
		if err := s.db.MarkAPIKeyActivityByHash(ctx, keyHash); err != nil {
			log.Printf("grpc: mark activity failed: method=%s client=%s err=%v", info.FullMethod, client, err)
		}

		log.Printf("grpc: auth ok: method=%s client=%s", info.FullMethod, client)
		resp, err := handler(ctx, req)
		if err != nil {
			log.Printf("grpc: unary call failed: method=%s client=%s duration=%s err=%v", info.FullMethod, client, time.Since(start), err)
			return nil, err
		}

		log.Printf("grpc: unary call completed: method=%s client=%s duration=%s", info.FullMethod, client, time.Since(start))
		return resp, nil
	}
}

func clientIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.Addr == nil {
		return "unknown"
	}

	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return p.Addr.String()
	}
	return host
}

func apiKeyHashFromContext(ctx context.Context) (string, bool) {
	v := ctx.Value(apiKeyHashContextKey)
	h, ok := v.(string)
	return h, ok && h != ""
}

func (s *Server) validateAPIKeyAndHash(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "missing metadata")
	}

	authHeader := md.Get("authorization")
	if len(authHeader) == 0 {
		return "", status.Error(codes.Unauthenticated, "missing authorization header")
	}

	bearer := authHeader[0]
	if !strings.HasPrefix(bearer, "Bearer ") {
		return "", status.Error(codes.Unauthenticated, "invalid authorization format")
	}
	key := bearer[len("Bearer "):]

	hashes, err := s.db.ListActiveKeyHashes(ctx)
	if err != nil {
		log.Printf("grpc: auth check db error: %v", err)
		return "", status.Errorf(codes.Internal, "auth check failed")
	}

	digest := sha256.Sum256([]byte(s.apiKeySalt + key))
	for _, hash := range hashes {
		if err := bcrypt.CompareHashAndPassword([]byte(hash), digest[:]); err == nil {
			return hash, nil
		}
	}

	return "", status.Error(codes.Unauthenticated, "invalid API key")
}
