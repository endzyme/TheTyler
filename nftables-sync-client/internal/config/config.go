package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

type PortRange struct {
	Start uint16
	End   uint16
}

func (r PortRange) String() string {
	if r.Start == r.End {
		return strconv.Itoa(int(r.Start))
	}
	return fmt.Sprintf("%d-%d", r.Start, r.End)
}

type Config struct {
	GRPCServer            string
	DevAllowInsecureGRPC  bool
	APIKey                string
	EnsureIntervalSeconds int
	NFTTable              string
	NFTPorts              string
	Ports                 []PortRange
	AlwaysAllowIPs        string
	StaticNets            []*net.IPNet
}

func Load() (*Config, error) {
	cfg := &Config{
		EnsureIntervalSeconds: 300,
		NFTTable:              "inet filter",
		NFTPorts:              "8920",
	}

	cfg.GRPCServer = os.Getenv("GRPC_SERVER")
	if cfg.GRPCServer == "" {
		return nil, fmt.Errorf("GRPC_SERVER is required")
	}

	cfg.DevAllowInsecureGRPC = strings.EqualFold(os.Getenv("DEV_ALLOW_INSECURE_GRPC"), "true")

	cfg.APIKey = os.Getenv("API_KEY")
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("API_KEY is required")
	}

	if v := os.Getenv("ENSURE_INTERVAL_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("ENSURE_INTERVAL_SECONDS must be a positive integer, got %q", v)
		}
		cfg.EnsureIntervalSeconds = n
	}

	if v := os.Getenv("NFT_TABLE"); v != "" {
		cfg.NFTTable = v
	}

	if v := os.Getenv("NFT_PORTS"); v != "" {
		cfg.NFTPorts = v
	}

	ports, err := parsePortSpecs(cfg.NFTPorts)
	if err != nil {
		return nil, fmt.Errorf("NFT_PORTS: %w", err)
	}
	cfg.Ports = ports

	if v := os.Getenv("ALWAYS_ALLOW_IPS"); v != "" {
		cfg.AlwaysAllowIPs = v
		nets, err := parseStaticNets(v)
		if err != nil {
			return nil, fmt.Errorf("ALWAYS_ALLOW_IPS: %w", err)
		}
		cfg.StaticNets = nets
	}

	return cfg, nil
}

func parsePortSpecs(s string) ([]PortRange, error) {
	var ranges []PortRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.IndexByte(part, '-'); idx >= 0 {
			startStr, endStr := part[:idx], part[idx+1:]
			start, err := parsePort(startStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range start %q: %w", startStr, err)
			}
			end, err := parsePort(endStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range end %q: %w", endStr, err)
			}
			if start > end {
				return nil, fmt.Errorf("range start %d > end %d", start, end)
			}
			ranges = append(ranges, PortRange{Start: start, End: end})
		} else {
			p, err := parsePort(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", part, err)
			}
			ranges = append(ranges, PortRange{Start: p, End: p})
		}
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("at least one port or range required")
	}
	// The kernel rejects overlapping intervals in a set, which would leave no
	// rules at all. It accepts exact duplicates, so those stay valid.
	for i, a := range ranges {
		for _, b := range ranges[i+1:] {
			if a != b && a.Start <= b.End && b.Start <= a.End {
				return nil, fmt.Errorf("%s overlaps %s", a, b)
			}
		}
	}
	return ranges, nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("must be a port number between 1 and 65535")
	}
	return uint16(n), nil
}

// Host bits in a CIDR are silently masked (e.g. "10.0.0.5/24" → 10.0.0.0/24).
func parseStaticNets(s string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.ContainsRune(part, '/') {
			ip := net.ParseIP(part)
			if ip == nil {
				return nil, fmt.Errorf("invalid address %q", part)
			}
			if ip.To4() != nil {
				part += "/32"
			} else {
				part += "/128"
			}
		}
		_, ipNet, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid address or CIDR %q: %w", part, err)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}
