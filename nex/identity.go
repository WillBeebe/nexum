package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/WillBeebe/nexum/v3/internal/message"
)

type Identity = message.Identity
type Public = message.Public

func NewIdentity() (Identity, error) { return message.NewIdentity() }

// TryHash returns the lowercase hex SHA-256 digest of the JSON encoding of v,
// returning an error instead of panicking when v cannot be JSON-marshaled.
func TryHash(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// Hash returns the lowercase hex SHA-256 digest of the JSON encoding of v.
// It panics if v cannot be JSON-marshaled; use TryHash for fallible inputs.
func Hash(v any) string {
	digest, err := TryHash(v)
	if err != nil {
		panic(err)
	}
	return digest
}
func Sign(i Identity, domain string, v any) []byte {
	return ed25519.Sign(i.Signing, []byte("nex-example/v1/"+domain+"/"+Hash(v)))
}
func Verify(p Public, domain string, v any, signature []byte) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if !ed25519.Verify(p.Signing, []byte("nex-example/v1/"+domain+"/"+Hash(v)), signature) {
		return errors.New("invalid signature")
	}
	return nil
}
