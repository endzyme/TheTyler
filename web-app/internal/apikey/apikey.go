// Package apikey hashes and checks the API keys that sync clients authenticate
// with. Changing the scheme invalidates every key already stored.
package apikey

import (
	"crypto/sha256"

	"golang.org/x/crypto/bcrypt"
)

func Hash(salt, key string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword(digest(salt, key), bcrypt.DefaultCost)
	return string(hash), err
}

func Matches(salt, key, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), digest(salt, key)) == nil
}

// bcrypt rejects input over 72 bytes, which a long salt would exceed.
func digest(salt, key string) []byte {
	sum := sha256.Sum256([]byte(salt + key))
	return sum[:]
}
