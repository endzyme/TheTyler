package email

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// smtpServer is a minimal server on 127.0.0.1. It stops replying when it
// receives a command starting with stallAt ("connect" stalls the greeting).
type smtpServer struct {
	cert    *tls.Certificate
	stallAt string
	// lines receives everything the client sent, prefixed "tls " once encrypted.
	lines chan []string
}

func (s *smtpServer) start(t *testing.T) *smtpMailer {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lis.Close() })
	s.lines = make(chan []string, 1)
	go func() {
		conn, err := lis.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		s.lines <- s.serve(conn)
	}()
	return &smtpMailer{host: "127.0.0.1", port: lis.Addr().(*net.TCPAddr).Port, from: "tyler@example.com"}
}

func (s *smtpServer) serve(conn net.Conn) (lines []string) {
	r := bufio.NewReader(conn)
	prefix, inData := "", false
	reply := func(text string) { conn.Write([]byte(text + "\r\n")) }
	if s.stallAt != "connect" {
		reply("220 ready")
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return lines
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, prefix+line)
		if inData {
			if line == "." {
				inData = false
				if s.stallAt != "." {
					reply("250 accepted")
				}
			}
			continue
		}
		verb, _, _ := strings.Cut(line, " ")
		if verb == s.stallAt || s.stallAt == "connect" {
			continue
		}
		switch verb {
		case "EHLO":
			if s.cert != nil && prefix == "" {
				reply("250-hi\r\n250 STARTTLS")
			} else if s.cert != nil {
				reply("250-hi\r\n250 AUTH PLAIN")
			} else {
				reply("250 hi")
			}
		case "STARTTLS":
			reply("220 go")
			conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*s.cert}})
			r = bufio.NewReader(conn)
			prefix = "tls "
		case "AUTH":
			reply("235 ok")
		case "DATA":
			inData = true
			reply("354 go")
		case "QUIT":
			reply("221 bye")
			return lines
		default:
			reply("250 ok")
		}
	}
}

func TestSMTPGivesUpOnStalledServer(t *testing.T) {
	for _, stallAt := range []string{"connect", "EHLO", "MAIL", "DATA", "."} {
		t.Run(stallAt, func(t *testing.T) {
			m := (&smtpServer{stallAt: stallAt}).start(t)
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- m.SendExpiryNotice(ctx, "bob@example.com", "https://x") }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("reported success although the server never accepted the mail")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("still blocked after the deadline")
			}
		})
	}
}

func TestSMTPAcceptedMailIsSuccessEvenIfQuitStalls(t *testing.T) {
	m := (&smtpServer{stallAt: "QUIT"}).start(t)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := m.SendExpiryNotice(ctx, "bob@example.com", "https://x"); err != nil {
		t.Fatal(err)
	}
}

func TestSMTPSendsCredentialsAndMailOverTLS(t *testing.T) {
	// Borrow httptest's certificate, which is valid for 127.0.0.1, and trust it.
	web := httptest.NewTLSServer(nil)
	defer web.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	block := &pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}
	if err := os.WriteFile(ca, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", ca)

	s := &smtpServer{cert: &web.TLS.Certificates[0]}
	m := s.start(t)
	m.user, m.pass = "user", "pass"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := m.SendMagicLink(ctx, "bob@example.com", "https://x/verify"); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(<-s.lines, "\n")
	for _, want := range []string{
		"tls AUTH PLAIN ",
		"tls MAIL FROM:<tyler@example.com>",
		"tls RCPT TO:<bob@example.com>",
		"tls Subject: Your access link",
		"tls https://x/verify",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("server did not receive %q in:\n%s", want, got)
		}
	}
}
