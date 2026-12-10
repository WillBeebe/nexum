package nexum

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestChargeDigestSHA256AndDomainSeparation(t *testing.T) {
	const domain = "nexum/charge/test/v1"
	payload := []byte("scope-budget-payload")

	var raw []byte
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(domain)))
	raw = append(raw, hdr[:]...)
	raw = append(raw, domain...)
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	raw = append(raw, hdr[:]...)
	raw = append(raw, payload...)
	want := sha256.Sum256(raw)

	got := ChargeDigest(domain, payload)
	if got != ChargeHash(want) {
		t.Fatalf("ChargeDigest mismatch: got %x, want %x", got, want)
	}

	// Pin SHA-256 output against unintended framing or hash changes.
	const wantHex = "5404f24dfd610089d944bff576bb8451a48703e5d10b9a6f91aa25ed1a50e8c0"
	if gotHex := hex.EncodeToString(got[:]); gotHex != wantHex {
		t.Fatalf("ChargeDigest hex = %s, want %s", gotHex, wantHex)
	}

	// Length prefixing prevents boundary-shift collisions.
	if ChargeDigest("a", []byte("bc")) == ChargeDigest("ab", []byte("c")) {
		t.Fatal("ChargeDigest collided across domain/payload boundary")
	}
	if ChargeDigest(domain, nil) != ChargeDigest(domain, []byte{}) {
		t.Fatal("nil and empty payload produced distinct digests")
	}
}

func TestChargeParty(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	got := ChargeParty(pub)
	want := Party(hex.EncodeToString(pub))
	if got != want || len(got) != 64 {
		t.Fatalf("ChargeParty = %q (len %d), want %q", got, len(got), want)
	}
}
