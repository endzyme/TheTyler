package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"

	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	"github.com/endzyme/the-tyler/web-app/internal/email"
	internalgrpc "github.com/endzyme/the-tyler/web-app/internal/grpc"
	"github.com/endzyme/the-tyler/web-app/internal/handler"

	tylerv1 "github.com/endzyme/the-tyler/proto/gen/tyler/v1"
)

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		next.ServeHTTP(rec, r)
		log.Printf("%s %s %d", r.Method, r.URL.Path, rec.status)
	})
}

func securityHeaders(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Prevent magic-link tokens in the URL from leaking via Referer.
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self' https://unpkg.com 'unsafe-inline'; style-src 'self' 'unsafe-inline'")
		if cfg.SecureCookie {
			h.Set("Strict-Transport-Security", "max-age=63072000")
		}
		next.ServeHTTP(w, r)
	})
}

const (
	maintenanceInterval = time.Hour
	expiryNoticeTimeout = 30 * time.Second
	// Caps all notices in one run, so that a stalled mail server cannot hold up
	// the next run and the revocations it pushes.
	expiryNoticesTimeout = 5 * time.Minute
)

func runMaintenance(ctx context.Context, database *db.DB, mailer email.Mailer, grpcSrv *internalgrpc.Server, cfg *config.Config) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			runMaintenanceOnce(ctx, database, mailer, grpcSrv, cfg)
			timer.Reset(maintenanceInterval)
		}
	}
}

func runMaintenanceOnce(ctx context.Context, database *db.DB, mailer email.Mailer, grpcSrv *internalgrpc.Server, cfg *config.Config) {
	// Must precede the emails: they say the IP has been removed, and a stalled
	// mail server must not delay revocation.
	grpcSrv.NotifyAll()

	emails, err := database.ListExpiredUnnotifiedEmails(ctx)
	if err != nil {
		log.Printf("maintenance: list expired: %v", err)
	} else {
		batchCtx, cancel := context.WithTimeout(ctx, expiryNoticesTimeout)
		defer cancel()
		sent := 0
		for i, addr := range emails {
			if batchCtx.Err() != nil {
				log.Printf("maintenance: out of time; leaving %d expiry notice(s) for the next run", len(emails)-i)
				break
			}
			if err := sendExpiryNotice(batchCtx, mailer, addr, cfg.BaseURL); err != nil {
				log.Printf("maintenance: send expiry notice to %q: %v", addr, err)
				continue // leave unnotified so it retries on the next run
			}
			sent++
			if err := database.MarkExpiredNotifiedForEmail(ctx, addr); err != nil {
				log.Printf("maintenance: mark notified %q: %v", addr, err)
			}
		}
		if sent > 0 {
			log.Printf("maintenance: sent expiry notices to %d recipient(s)", sent)
		}
	}

	// A record must outlive its token, or the link could be used again. The 24h
	// minimum covers links sent before an operator shortened TokenExpiry.
	if err := database.DeleteExpiredTokens(ctx, max(24*time.Hour, cfg.TokenExpiry)); err != nil {
		log.Printf("maintenance: delete expired tokens: %v", err)
	}
}

func sendExpiryNotice(ctx context.Context, mailer email.Mailer, addr, baseURL string) error {
	ctx, cancel := context.WithTimeout(ctx, expiryNoticeTimeout)
	defer cancel()
	return mailer.SendExpiryNotice(ctx, addr, baseURL)
}

// version is the release version, injected at build time via -ldflags
// "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version" || os.Args[1] == "version") {
		fmt.Println(version)
		return
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", cfg.DatabaseURL)
	database, err := db.Open(dsn, cfg.IPTTLDays)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	defer database.Close()

	for _, adminEmail := range cfg.AdminEmails {
		if err := database.AddAuthorizedEmail(context.Background(), adminEmail); err != nil {
			log.Fatalf("seeding admin email %s: %v", adminEmail, err)
		}
		log.Printf("admin email authorized: %s", adminEmail)
	}

	mailer, err := email.New(cfg.EmailDriver, email.MailerConfig{
		SMTPHost:     cfg.SMTPHost,
		SMTPPort:     cfg.SMTPPort,
		SMTPUser:     cfg.SMTPUser,
		SMTPPass:     cfg.SMTPPass,
		SMTPFrom:     cfg.SMTPFrom,
		ResendAPIKey: cfg.ResendAPIKey,
		ResendFrom:   cfg.ResendFrom,
	})
	if err != nil {
		log.Fatalf("email: %v", err)
	}

	grpcSrv := internalgrpc.NewServer(database, cfg.APIKeySalt)
	grpcServer := grpc.NewServer(
		grpc.ChainStreamInterceptor(grpcSrv.APIKeyInterceptor()),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             20 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    60 * time.Second,
			Timeout: 20 * time.Second,
		}),
	)
	tylerv1.RegisterAllowlistServiceServer(grpcServer, grpcSrv)

	h, err := handler.New(cfg, database, mailer, grpcSrv, version)
	if err != nil {
		log.Fatalf("handler: %v", err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	httpServer := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.HTTPPort),
		Handler:      logRequests(securityHeaders(cfg, mux)),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	grpcLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.GRPCPort))
	if err != nil {
		log.Fatalf("grpc listen: %v", err)
	}

	go func() {
		log.Printf("HTTP listening on :%d", cfg.HTTPPort)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("http: %v", err)
			os.Exit(1)
		}
	}()

	go func() {
		log.Printf("gRPC listening on :%d", cfg.GRPCPort)
		if err := grpcServer.Serve(grpcLn); err != nil {
			log.Printf("grpc: %v", err)
		}
	}()

	go runMaintenance(ctx, database, mailer, grpcSrv, cfg)

	<-ctx.Done()
	log.Println("shutting down...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("http shutdown: %v", err)
	}
	grpcSrv.Shutdown()

	grpcStopped := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(grpcStopped)
	}()

	select {
	case <-grpcStopped:
	case <-time.After(10 * time.Second):
		log.Printf("grpc graceful shutdown timed out; forcing stop")
		grpcServer.Stop()
	}

	log.Println("stopped")
}
