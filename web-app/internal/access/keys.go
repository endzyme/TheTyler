package access

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"

	"github.com/endzyme/the-tyler/web-app/internal/apikey"
)

var (
	ErrInvalidKey     = errors.New("invalid API key")
	ErrUnknownKey     = errors.New("unknown API key")
	ErrInvalidNetwork = errors.New("invalid IP address or CIDR")
)

// CreateKey returns the plaintext key, which is not stored and cannot be
// recovered later.
func (s *Service) CreateKey(ctx context.Context, name string) (id int64, key string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return 0, "", fmt.Errorf("generate key: %w", err)
	}
	key = base64.URLEncoding.EncodeToString(raw)
	hash, err := apikey.Hash(s.apiKeySalt, key)
	if err != nil {
		return 0, "", fmt.Errorf("hash key: %w", err)
	}
	id, err = s.db.CreateAPIKey(ctx, name, hash)
	if err != nil {
		return 0, "", err
	}
	return id, key, nil
}

// DisableKey makes each client using the key receive a last snapshot without
// the key's networks and then disconnect.
func (s *Service) DisableKey(ctx context.Context, id int64) error {
	hash, err := s.db.GetAPIKeyHash(ctx, id)
	if err != nil {
		return err
	}
	if err := s.db.DisableAPIKey(ctx, id); err != nil {
		return err
	}
	s.notifyKey(hash)
	return nil
}

// EnableKey needs no signal: a disabled key has no connected clients.
func (s *Service) EnableKey(ctx context.Context, id int64) error {
	return s.db.EnableAPIKey(ctx, id)
}

// DeleteDisabledKey does nothing if the key is still enabled.
func (s *Service) DeleteDisabledKey(ctx context.Context, id int64) error {
	return s.db.DeleteDisabledAPIKey(ctx, id)
}

func (s *Service) AddKeyNetwork(ctx context.Context, keyID int64, network string) error {
	return s.changeKeyNetwork(ctx, keyID, network, s.db.AddAPIKeyCIDR)
}

func (s *Service) RemoveKeyNetwork(ctx context.Context, keyID int64, network string) error {
	return s.changeKeyNetwork(ctx, keyID, network, s.db.RemoveAPIKeyCIDR)
}

func (s *Service) changeKeyNetwork(ctx context.Context, keyID int64, network string, change func(context.Context, int64, string) error) error {
	cidr, ok := canonicalizeCIDR(network)
	if !ok {
		return ErrInvalidNetwork
	}
	hash, err := s.db.GetAPIKeyHash(ctx, keyID)
	if err != nil {
		return err
	}
	if hash == "" {
		return ErrUnknownKey
	}
	if err := change(ctx, keyID, cidr); err != nil {
		return err
	}
	s.notifyKey(hash)
	return nil
}

// AuthenticateKey returns the stored hash that identifies an enabled key, or
// ErrInvalidKey.
func (s *Service) AuthenticateKey(ctx context.Context, key string) (keyHash string, err error) {
	hashes, err := s.db.ListActiveKeyHashes(ctx)
	if err != nil {
		return "", err
	}
	for _, hash := range hashes {
		if !apikey.Matches(s.apiKeySalt, key, hash) {
			continue
		}
		if err := s.db.MarkAPIKeyActivityByHash(ctx, hash); err != nil {
			log.Printf("access: mark key activity: %v", err)
		}
		return hash, nil
	}
	return "", ErrInvalidKey
}
