package email

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"
)

type smtpMailer struct {
	host string
	port int
	user string
	pass string
	from string
}

func (m *smtpMailer) SendMagicLink(ctx context.Context, to, link string) error {
	return m.send(ctx, to, "Your access link",
		"Click the link below to authorize your IP address.\r\n"+
			"This link expires in 15 minutes and can only be used once.\r\n"+
			"\r\n"+
			link+"\r\n"+
			"\r\n"+
			"Bookmark this link for future access requests.\r\n",
	)
}

func (m *smtpMailer) SendExpiryNotice(ctx context.Context, to, baseURL string) error {
	return m.send(ctx, to, "Your access has expired",
		"Your authorized IP address has expired and has been removed from the allowlist.\r\n"+
			"Sign in from the network you want to authorize to refresh it:\r\n"+
			"\r\n"+
			baseURL+"\r\n",
	)
}

func (m *smtpMailer) send(ctx context.Context, to, subject, text string) error {
	// Strip CRLF to prevent SMTP header injection.
	to = strings.NewReplacer("\r", "", "\n", "").Replace(to)
	subject = strings.NewReplacer("\r", "", "\n", "").Replace(subject)

	body := []byte(
		"To: " + to + "\r\n" +
			"From: " + m.from + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n" +
			"\r\n" +
			text,
	)

	return m.deliver(ctx, to, body)
}

// deliver does what smtp.SendMail does, but gives up at ctx's deadline.
// SendMail has no timeout, so a stalled server would block it forever.
func (m *smtpMailer) deliver(ctx context.Context, to string, body []byte) error {
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", m.host, m.port))
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}

	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: m.host}); err != nil {
			return err
		}
	}
	if m.user != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("smtp: server doesn't support AUTH")
		}
		if err := c.Auth(smtp.PlainAuth("", m.user, m.pass, m.host)); err != nil {
			return err
		}
	}
	if err := c.Mail(m.from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server has accepted the mail, so a failed goodbye must not cause a resend.
	_ = c.Quit()
	return nil
}
