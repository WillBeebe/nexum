package pactum

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/WillBeebe/nexum/v3/pactum/internal/policycore"
)

const digestPrefix = "sha256:"

// CanonicalJSON encodes v into deterministic compact JSON bytes.
// All Pactum structures avoid floating-point numbers and sort slices and map
// keys canonically before serialization so identical semantic values always
// hash to the exact same digest.
func CanonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonical json marshal: %w", err)
	}
	return b, nil
}

// CanonicalDigest returns the "sha256:<64-lowercase-hex>" digest of v's
// canonical JSON representation.
func CanonicalDigest(v any) (string, error) {
	b, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return digestPrefix + hex.EncodeToString(sum[:]), nil
}

// IsValidDigest reports whether s is a well-formed "sha256:<64-hex>" digest.
func IsValidDigest(s string) bool {
	ok, err := policycore.TryIsValidDigest(s)
	return err == nil && ok
}
