package access

import (
	"context"
	"log"
	"time"
)

const (
	expiryStartDelay = time.Minute
	expiryInterval   = time.Hour

	expiryNoticeTimeout = 30 * time.Second
	// Caps all notices in one run, so that a stalled mail server cannot hold up
	// the next run and the revocations it pushes.
	expiryNoticesTimeout = 5 * time.Minute
)

type ExpiryMailer interface {
	SendExpiryNotice(ctx context.Context, to, baseURL string) error
}

// RunExpiry makes clients drop IPs that have passed their TTL, and emails the
// users affected, every hour. Nothing else signals an expiry. Once ctx is done it
// finishes the email it is sending, if any, and returns.
func (s *Service) RunExpiry(ctx context.Context, mailer ExpiryMailer, baseURL string) {
	timer := time.NewTimer(expiryStartDelay)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.expireIPs(ctx, mailer, baseURL)
			timer.Reset(expiryInterval)
		}
	}
}

func (s *Service) expireIPs(ctx context.Context, mailer ExpiryMailer, baseURL string) {
	// Must precede the emails: they say the IP has been removed, and a stalled
	// mail server must not delay revocation.
	s.notifyAll()

	emails, err := s.db.ListExpiredUnnotifiedEmails(ctx)
	if err != nil {
		log.Printf("expiry: list expired: %v", err)
		return
	}

	// Shutdown must not interrupt an email or the write that records it, or the
	// user would get the same notice again after the restart.
	uncanceled := context.WithoutCancel(ctx)
	batchCtx, cancel := context.WithTimeout(uncanceled, expiryNoticesTimeout)
	defer cancel()
	sent := 0
	for i, addr := range emails {
		if ctx.Err() != nil || batchCtx.Err() != nil {
			log.Printf("expiry: stopping early; leaving %d expiry notice(s) for the next run", len(emails)-i)
			break
		}
		if err := sendExpiryNotice(batchCtx, mailer, addr, baseURL); err != nil {
			log.Printf("expiry: send notice to %q: %v", addr, err)
			continue // leave unnotified so it retries on the next run
		}
		sent++
		if err := s.db.MarkExpiredNotifiedForEmail(uncanceled, addr); err != nil {
			log.Printf("expiry: mark notified %q: %v", addr, err)
		}
	}
	if sent > 0 {
		log.Printf("expiry: sent notices to %d recipient(s)", sent)
	}
}

func sendExpiryNotice(ctx context.Context, mailer ExpiryMailer, addr, baseURL string) error {
	ctx, cancel := context.WithTimeout(ctx, expiryNoticeTimeout)
	defer cancel()
	return mailer.SendExpiryNotice(ctx, addr, baseURL)
}
