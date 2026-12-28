// Package grpctest connects a real sync-client stream to a Server in tests.
package grpctest

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"

	tylerv1 "github.com/endzyme/the-tyler/proto/gen/tyler/v1"
	"github.com/endzyme/the-tyler/web-app/internal/access"
	"github.com/endzyme/the-tyler/web-app/internal/apikey"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	internalgrpc "github.com/endzyme/the-tyler/web-app/internal/grpc"
)

const salt = "salt"

func CreateKey(t *testing.T, database *db.DB, key string) int64 {
	t.Helper()
	hash, err := apikey.Hash(salt, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := database.CreateAPIKey(t.Context(), key, hash)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Subscribe returns once the stream is registered for updates, along with the
// initial snapshot.
func Subscribe(t *testing.T, database *db.DB, key string) (*access.Service, tylerv1.AllowlistService_SubscribeClient, *tylerv1.AllowlistSnapshot) {
	t.Helper()
	accessSvc := access.New(database, salt)
	srv := internalgrpc.NewServer(accessSvc)
	server := grpc.NewServer(grpc.ChainStreamInterceptor(srv.APIKeyInterceptor()))
	tylerv1.RegisterAllowlistServiceServer(server, srv)
	ln := bufconn.Listen(1 << 16)
	go server.Serve(ln)
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("passthrough:///test",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return ln.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+key)
	stream, err := tylerv1.NewAllowlistServiceClient(conn).Subscribe(ctx, &tylerv1.SubscribeRequest{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	for len(accessSvc.ConnectedClients()) == 0 {
		if ctx.Err() != nil {
			t.Fatal("subscriber was never registered")
		}
		time.Sleep(time.Millisecond)
	}
	return accessSvc, stream, first
}
