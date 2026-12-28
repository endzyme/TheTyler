package apikey

import (
	"strings"
	"testing"
)

func TestHashMatchesOnlyItsKeyAndSalt(t *testing.T) {
	salt := strings.Repeat("s", 100)
	hash, err := Hash(salt, "key")
	if err != nil {
		t.Fatal(err)
	}
	if !Matches(salt, "key", hash) {
		t.Error("key does not match its own hash")
	}
	if Matches(salt, "other", hash) {
		t.Error("a different key matches")
	}
	if Matches("other", "key", hash) {
		t.Error("a different salt matches")
	}
}

// Keys are stored only as hashes, so existing deployments depend on this format.
func TestStoredHashStillMatches(t *testing.T) {
	const stored = "$2a$04$EU8zwWtzfGmZF1CUCsJihORUb7hnZlUkZOM357CrlX5hipFPwLHhW"
	if !Matches("salt", "key", stored) {
		t.Error("a hash stored by an earlier release no longer matches")
	}
}
