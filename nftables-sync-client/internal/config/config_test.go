package config

import (
	"strings"
	"testing"
)

func TestParsePortSpecsRejectsOverlaps(t *testing.T) {
	cases := []struct{ in, a, b string }{
		{"8000-8010,8005", "8000-8010", "8005"},
		{"8005,8000-8010", "8005", "8000-8010"},
		{"22-30,25-40", "22-30", "25-40"},
		{"22,22-30", "22", "22-30"},
		{"22-30,30", "22-30", "30"},
		{"22-30,443,30-40", "22-30", "30-40"},
		{"65535,1-65535", "65535", "1-65535"},
	}
	for _, tc := range cases {
		_, err := parsePortSpecs(tc.in)
		if err == nil {
			t.Errorf("parsePortSpecs(%q) accepted an overlap", tc.in)
			continue
		}
		if want := tc.a + " overlaps " + tc.b; !strings.Contains(err.Error(), want) {
			t.Errorf("parsePortSpecs(%q) error = %q, want it to contain %q", tc.in, err, want)
		}
	}
}

func TestParsePortSpecsAcceptsNonOverlapping(t *testing.T) {
	for _, in := range []string{
		"8920",
		"22-25,26-30",
		"26-30,22-25",
		"80,81",
		"22,22",
		"22-30,22-30",
		"65535",
		"65534,65535",
		"1-65535",
	} {
		if _, err := parsePortSpecs(in); err != nil {
			t.Errorf("parsePortSpecs(%q) = %v, want nil", in, err)
		}
	}
}
