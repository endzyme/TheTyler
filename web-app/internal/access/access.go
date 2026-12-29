// Package access holds the rules for who may reach the protected servers.
//
// Every change to access goes through a Service method, which checks it, writes
// it and signals the connected sync clients. Callers cannot forget a step.
package access

import (
	"context"
	"errors"
	"log"
	"sync"

	"github.com/endzyme/the-tyler/web-app/internal/db"
)

var ErrNotAuthorized = errors.New("email is not authorized")

type Service struct {
	db         *db.DB
	apiKeySalt string

	mu      sync.RWMutex
	clients map[uint64]*Client
	nextID  uint64
}

func New(database *db.DB, apiKeySalt string) *Service {
	return &Service{
		db:         database,
		apiKeySalt: apiKeySalt,
		clients:    make(map[uint64]*Client),
	}
}

func (s *Service) IsEmailAuthorized(ctx context.Context, email string) (bool, error) {
	return s.db.IsEmailAuthorized(ctx, email)
}

// AddEmail needs no signal: the email has no IPs until its user adds one.
func (s *Service) AddEmail(ctx context.Context, email string) error {
	return s.db.AddAuthorizedEmail(ctx, email)
}

// RemoveEmail also removes the email's IPs.
func (s *Service) RemoveEmail(ctx context.Context, email string) error {
	if err := s.db.RemoveAuthorizedEmail(ctx, email); err != nil {
		return err
	}
	s.notifyAll()
	return nil
}

// AuthorizeIP allows ip for email, or restarts its TTL. It returns
// ErrNotAuthorized if the email has been removed: sessions live for 30 days, so
// a removed user could otherwise keep adding IPs until their cookie expired.
func (s *Service) AuthorizeIP(ctx context.Context, email, ip string) (existed bool, err error) {
	existing, err := s.db.GetIPRecord(ctx, email, ip)
	if err != nil {
		return false, err
	}
	saved, err := s.db.SaveIPRecord(ctx, email, ip)
	if err != nil {
		return false, err
	}
	if !saved {
		return false, ErrNotAuthorized
	}
	s.notifyAll()
	return existing != nil, nil
}

type IPStatus int

const (
	IPUnknown IPStatus = iota
	IPLive
	IPExpired
)

// VisitFrom reports the status of ip for email. A live IP has its TTL
// restarted, which needs no signal because clients already allow it.
func (s *Service) VisitFrom(ctx context.Context, email, ip string) (IPStatus, error) {
	record, err := s.db.GetIPRecord(ctx, email, ip)
	if err != nil {
		return IPUnknown, err
	}
	if record == nil {
		return IPUnknown, nil
	}
	if record.Expired {
		return IPExpired, nil
	}
	refreshed, err := s.db.RefreshIPRecord(ctx, email, ip)
	if err != nil {
		log.Printf("access: refresh TTL for %s: %v", ip, err)
		return IPLive, nil
	}
	if !refreshed {
		// The IP or the email was removed after the read above.
		return IPUnknown, nil
	}
	return IPLive, nil
}

func (s *Service) RemoveIP(ctx context.Context, email, ip string) error {
	if err := s.db.RemoveIPRecord(ctx, email, ip); err != nil {
		return err
	}
	s.notifyAll()
	return nil
}
