package access

import "testing"

func TestNormalizeIP(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"ipv4 passthrough", "203.0.113.7", "203.0.113.7"},
		{"ipv6 reduced to /64", "2001:db8:abcd:1234:5678:9abc:def0:1234", "2001:db8:abcd:1234::/64"},
		{"ipv6 already on boundary", "2001:db8:abcd:1234::", "2001:db8:abcd:1234::/64"},
		{"ipv6 compressed forms collapse equally", "2001:0db8:abcd:1234:0000:0000:0000:0001", "2001:db8:abcd:1234::/64"},
		{"ipv4-mapped ipv6 becomes ipv4", "::ffff:203.0.113.7", "203.0.113.7"},
		{"invalid", "not-an-ip", ""},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeIP(tc.in); got != tc.want {
				t.Fatalf("NormalizeIP(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizeIPStableAcrossRotation(t *testing.T) {
	a := NormalizeIP("2001:db8:1:2:aaaa:bbbb:cccc:dddd")
	b := NormalizeIP("2001:db8:1:2:1111:2222:3333:4444")
	if a != b {
		t.Fatalf("addresses in the same /64 normalized differently: %q vs %q", a, b)
	}
	if a != "2001:db8:1:2::/64" {
		t.Fatalf("got %q, want 2001:db8:1:2::/64", a)
	}
}

func TestCanonicalizeCIDR(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"203.0.113.0/24", "203.0.113.0/24", true},
		{"203.0.113.5/24", "203.0.113.0/24", true},
		{"10.0.0.1", "10.0.0.1/32", true},
		{"2001:db8::/48", "2001:db8::/48", true},
		{"2001:db8:abcd:1234::1", "2001:db8:abcd:1234::1/128", true},
		{"  10.0.0.0/8  ", "10.0.0.0/8", true},
		{"not-an-ip", "", false},
		{"10.0.0.0/33", "", false},
		{"0.0.0.0/0", "", false},
		{"::/0", "", false},
		{"", "", false},

		{"::ffff:8.8.8.8", "8.8.8.8/32", true},
		{"::ffff:10.0.0.5", "10.0.0.5/32", true},
		{"::ffff:0:0/96", "", false},

		{"fe80::1%eth0", "", false},
	}
	for _, tc := range cases {
		got, ok := canonicalizeCIDR(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("canonicalizeCIDR(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
