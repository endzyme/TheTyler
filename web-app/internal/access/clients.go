package access

import (
	"context"
	"slices"
	"sort"
	"time"
)

const snapshotBuildTimeout = 5 * time.Second

// Client is a connected sync client.
type Client struct {
	ID uint64

	service *Service
	// Holds at most one pending signal. The snapshot is read from the database
	// after the signal is taken, so one signal covers any number of changes.
	changed chan struct{}
	keyHash string
	conn    ClientConn
}

type ClientConn struct {
	IP          string
	Version     string
	ConnectedAt time.Time
}

// Snapshot is everything one client should allow.
type Snapshot struct {
	IPs   []string
	CIDRs []string
	// KeyActive is false once the client's key is disabled. The client must
	// still be sent this snapshot, which no longer has the key's CIDRs.
	KeyActive bool
}

// Connect registers a client for signals. Call it before reading the first
// snapshot, or a change made in between is missed.
func (s *Service) Connect(keyHash, ip, version string) *Client {
	c := &Client{
		service: s,
		changed: make(chan struct{}, 1),
		keyHash: keyHash,
		conn:    ClientConn{IP: ip, Version: version, ConnectedAt: time.Now().UTC()},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c.ID = s.nextID
	s.nextID++
	s.clients[c.ID] = c
	return c
}

func (c *Client) Disconnect() {
	c.service.mu.Lock()
	defer c.service.mu.Unlock()
	delete(c.service.clients, c.ID)
}

// Changed receives a value when the client needs a fresh snapshot.
func (c *Client) Changed() <-chan struct{} { return c.changed }

// Snapshot reads the client's current allowlist. An empty list tells the client
// to remove those networks from its firewall, so any query error must fail the
// whole snapshot.
func (c *Client) Snapshot(ctx context.Context) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, snapshotBuildTimeout)
	defer cancel()
	database := c.service.db

	// Must precede the CIDR query, which returns none for a disabled key. In the
	// other order a key disabled in between would get its CIDRs, then a close.
	activeHashes, err := database.ListActiveKeyHashes(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	ips, err := database.GetActiveIPs(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	cidrs, err := database.ListCIDRsForKeyHash(ctx, c.keyHash)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		IPs:       ips,
		CIDRs:     cidrs,
		KeyActive: slices.Contains(activeHashes, c.keyHash),
	}, nil
}

// notifyAll signals every client. It never blocks. Call it after the change is
// committed.
func (s *Service) notifyAll() { s.notify("") }

// notifyKey is notifyAll for one key's clients.
func (s *Service) notifyKey(keyHash string) {
	if keyHash == "" {
		return
	}
	s.notify(keyHash)
}

func (s *Service) notify(keyHash string) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, c := range s.clients {
		if keyHash != "" && c.keyHash != keyHash {
			continue
		}
		select {
		case c.changed <- struct{}{}:
		default:
		}
	}
}

// ConnectedClients lists connections by key hash, oldest first.
func (s *Service) ConnectedClients() map[string][]ClientConn {
	out := map[string][]ClientConn{}

	s.mu.RLock()
	for _, c := range s.clients {
		out[c.keyHash] = append(out[c.keyHash], c.conn)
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
