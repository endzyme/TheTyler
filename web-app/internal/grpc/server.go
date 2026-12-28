package grpc

import (
	"context"
	"errors"
	"log"
	"net"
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
	"github.com/endzyme/the-tyler/web-app/internal/access"
)

type contextKey string

const apiKeyHashContextKey contextKey = "grpc_api_key_hash"

const snapshotRetryDelay = time.Second

type wrappedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedServerStream) Context() context.Context {
	return w.ctx
}

type Server struct {
	tylerv1.UnimplementedAllowlistServiceServer
	access       *access.Service
	shutdownCh   chan struct{}
	shutdownOnce sync.Once
}

func NewServer(accessSvc *access.Service) *Server {
	return &Server{
		access:     accessSvc,
		shutdownCh: make(chan struct{}),
	}
}

func (s *Server) Subscribe(req *tylerv1.SubscribeRequest, stream tylerv1.AllowlistService_SubscribeServer) error {
	ctx := stream.Context()
	keyHash, _ := apiKeyHashFromContext(ctx)

	ip := clientIP(ctx)
	client := s.access.Connect(keyHash, ip, req.GetClientVersion())
	log.Printf("grpc: subscriber registered: id=%d method=%s client=%s", client.ID, "/tyler.v1.AllowlistService/Subscribe", ip)
	defer func() {
		client.Disconnect()
		log.Printf("grpc: subscriber removed: id=%d client=%s", client.ID, ip)
	}()

	for {
		var retry <-chan time.Time
		snap, err := client.Snapshot(ctx)
		if err != nil {
			// Retry on the open stream: a client whose key was just disabled
			// could not reconnect to learn that its CIDRs are gone.
			log.Printf("grpc: subscribe: build snapshot failed, will retry: client=%s err=%v", ip, err)
			retry = time.After(snapshotRetryDelay)
		} else {
			if err := stream.Send(&tylerv1.AllowlistSnapshot{
				Ips:         snap.IPs,
				Cidrs:       snap.CIDRs,
				GeneratedAt: timestamppb.New(time.Now().UTC()),
			}); err != nil {
				log.Printf("grpc: subscribe: stream send failed: client=%s err=%v", ip, err)
				return err
			}
			if !snap.KeyActive {
				log.Printf("grpc: closing stream with revoked key: id=%d client=%s", client.ID, ip)
				return nil
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-s.shutdownCh:
			return nil
		case <-client.Changed():
		case <-retry:
		}
	}
}

func (s *Server) Shutdown() {
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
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

	keyHash, err := s.access.AuthenticateKey(ctx, key)
	if errors.Is(err, access.ErrInvalidKey) {
		return "", status.Error(codes.Unauthenticated, "invalid API key")
	}
	if err != nil {
		log.Printf("grpc: auth check db error: %v", err)
		return "", status.Errorf(codes.Internal, "auth check failed")
	}
	return keyHash, nil
}
