package settle

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

func testSettleRSAModulusOfBits(t *testing.T, bits int) *big.Int {
	t.Helper()
	pBits := bits / 2
	qBits := bits - pBits
	for {
		p, err := rand.Prime(rand.Reader, pBits)
		if err != nil {
			t.Fatal(err)
		}
		q, err := rand.Prime(rand.Reader, qBits)
		if err != nil {
			t.Fatal(err)
		}
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() == bits {
			return n
		}
	}
}

// TestV202_VerifyPublicRejectsMaliciousPrimePowerModuli verifies BUG-01:
// settle.VerifyPublic rejects sub-3072-bit RSA moduli (512, 1024, 2048, 3071),
// prime-power modulus N=3^1939 (>=3072 bits, small prime factor), and
// N=65539^193 (>=3072 bits, all prime factors > 65537, blocked by GMR coprimality NIZK).
func TestV202_VerifyPublicRejectsMaliciousPrimePowerModuli(t *testing.T) {
	ct := []byte{1}
	dummyProof := []byte(`{"as":["AQ==","AQ==","AQ==","AQ==","AQ==","AQ==","AQ==","AQ=="],"zs":["AQ==","AQ==","AQ==","AQ==","AQ==","AQ==","AQ==","AQ=="],"r":["Ag==","Ag==","Ag==","Ag==","Ag==","Ag==","Ag==","Ag=="]}`)

	// Case 0: sub-3072-bit well-formed RSA moduli are rejected by FromPublic floor.
	for _, weakBits := range []int{512, 1024, 2048, 3071} {
		weakN := testSettleRSAModulusOfBits(t, weakBits)
		if err := VerifyPublic(weakN.Bytes(), [][]byte{ct}, ct, 3, dummyProof); err == nil {
			t.Fatalf("VerifyPublic accepted sub-3072-bit (%d-bit) modulus", weakBits)
		}
	}

	// Case 1: N = 3^1939 (3074 bits >= 3072) rejected by FromPublic trial division / square checks.
	n3 := new(big.Int).Exp(big.NewInt(3), big.NewInt(1939), nil)
	if err := VerifyPublic(n3.Bytes(), [][]byte{ct}, ct, 3, dummyProof); err == nil {
		t.Fatal("VerifyPublic accepted prime-power modulus N=3^1939")
	}

	// Case 2: N = 65539^193 (3089 bits >= 3072) passes FromPublic but fails GMR coprimality NIZK.
	p := big.NewInt(65539)
	nLarge := new(big.Int).Exp(p, big.NewInt(193), nil)
	if _, err := he.FromPublic(nLarge.Bytes()); err != nil {
		t.Fatalf("expected N=65539^193 to pass FromPublic so VerifyPublic tests GMR: %v", err)
	}
	for _, amount := range []int64{65539, 65539 * 1000} {
		if err := VerifyPublic(nLarge.Bytes(), [][]byte{ct}, ct, amount, dummyProof); err == nil {
			t.Fatalf("VerifyPublic accepted prime-power modulus N=65539^193 for amount=%d", amount)
		}
	}
}

// TestV202_VerifyPublicRejectsNonCanonicalCiphertextAndMalleatedProof verifies BUG-29:
// VerifyPublic rejects leading-zero-padded ciphertexts, leading-zero-padded aggregate,
// and malleated proof JSON (leading zeros in A/Z/R, unknown JSON fields, trailing bytes).
func TestV202_VerifyPublicRejectsNonCanonicalCiphertextAndMalleatedProof(t *testing.T) {
	l := sharedLedger3072(t)
	c1, err := l.SealLock(100)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := l.SealLock(250)
	if err != nil {
		t.Fatal(err)
	}
	agg, err := l.Aggregate([][]byte{c1, c2})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := l.ProveEqual(agg, 350)
	if err != nil {
		t.Fatal(err)
	}

	// Sanity: valid inputs must verify.
	if err := VerifyPublic(l.PublicModulus(), [][]byte{c1, c2}, agg, 350, proof); err != nil {
		t.Fatalf("valid VerifyPublic rejected: %v", err)
	}

	// Non-canonical leading-zero ciphertext.
	c1Padded := append([]byte{0x00, 0x00, 0x00}, c1...)
	if err := VerifyPublic(l.PublicModulus(), [][]byte{c1Padded, c2}, agg, 350, proof); err == nil {
		t.Fatal("VerifyPublic accepted leading-zero padded ciphertext")
	}

	// Non-canonical leading-zero aggregate.
	aggPadded := append([]byte{0x00}, agg...)
	if err := VerifyPublic(l.PublicModulus(), [][]byte{c1, c2}, aggPadded, 350, proof); err == nil {
		t.Fatal("VerifyPublic accepted leading-zero padded aggregate")
	}

	// Malleated proof JSON with leading zeros in As/Zs and unknown field.
	var pf struct {
		As [][]byte `json:"as"`
		Zs [][]byte `json:"zs"`
		R  [][]byte `json:"r"`
	}
	if err := json.Unmarshal(proof, &pf); err != nil {
		t.Fatal(err)
	}
	malleatedProof, err := json.Marshal(struct {
		As    [][]byte `json:"as"`
		Zs    [][]byte `json:"zs"`
		R     [][]byte `json:"r"`
		Extra string   `json:"extra"`
	}{
		As:    pf.As,
		Zs:    pf.Zs,
		R:     pf.R,
		Extra: "tamper",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPublic(l.PublicModulus(), [][]byte{c1, c2}, agg, 350, malleatedProof); err == nil {
		t.Fatal("VerifyPublic accepted proof JSON with unknown field")
	}

	padAs := append([][]byte(nil), pf.As...)
	padAs[0] = append([]byte{0x00}, pf.As[0]...)
	padZs := append([][]byte(nil), pf.Zs...)
	padZs[0] = append([]byte{0x00}, pf.Zs[0]...)
	paddedAZProof, err := json.Marshal(struct {
		As [][]byte `json:"as"`
		Zs [][]byte `json:"zs"`
		R  [][]byte `json:"r"`
	}{
		As: padAs,
		Zs: padZs,
		R:  pf.R,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPublic(l.PublicModulus(), [][]byte{c1, c2}, agg, 350, paddedAZProof); err == nil {
		t.Fatal("VerifyPublic accepted proof JSON with leading-zero As/Zs")
	}

	if err := VerifyPublic(l.PublicModulus(), [][]byte{c1, c2}, agg, 350, append(bytes.Clone(proof), []byte("{}")...)); err == nil {
		t.Fatal("VerifyPublic accepted proof JSON with trailing bytes")
	}
}

// TestV202_AggregateSingleLockValidatesUnitCanonicalAndCopies verifies BUG-32:
// EncryptedLedger.Aggregate validates canonical unit membership on single-element input
// and returns a defensive copy that does not alias the caller's slice.
func TestV202_AggregateSingleLockValidatesUnitCanonicalAndCopies(t *testing.T) {
	l := sharedLedger3072(t)
	if _, err := l.Aggregate([][]byte{{0}}); err == nil {
		t.Fatal("Aggregate accepted non-unit 0")
	}
	if _, err := l.Aggregate([][]byte{nil}); err == nil {
		t.Fatal("Aggregate accepted empty ciphertext")
	}
	if _, err := l.Aggregate([][]byte{l.PublicModulus()}); err == nil {
		t.Fatal("Aggregate accepted non-unit N")
	}

	ct, err := l.SealLock(10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Aggregate([][]byte{append([]byte{0x00}, ct...)}); err == nil {
		t.Fatal("Aggregate accepted leading-zero non-canonical single ciphertext")
	}

	orig := append([]byte(nil), ct...)
	sum, err := l.Aggregate([][]byte{ct})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sum, orig) {
		t.Fatal("single-lock Aggregate did not preserve ciphertext value")
	}
	sum[0] ^= 0xff
	if !bytes.Equal(ct, orig) {
		t.Fatal("single-lock Aggregate aliased caller input slice")
	}
}

// TestV202_RootMerkleDomainSeparationAndCollisionResistance verifies BUG-31:
// settle.Root prevents odd-leaf duplication, leaf/internal confusion,
// variable-length hex split collisions, and empty-slice vs empty-string collisions.
func TestV202_RootMerkleDomainSeparationAndCollisionResistance(t *testing.T) {
	h := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	a, b, c := h("receipt-1"), h("receipt-2"), h("receipt-3")

	if Root([]string{a, b, c}) == Root([]string{a, b, c, c}) {
		t.Fatal("settle.Root suffered CVE-2012-2459 odd-leaf duplication collision")
	}
	ab := Root([]string{a, b})
	if ab == Root([]string{ab}) {
		t.Fatal("settle.Root suffered leaf-vs-internal confusion collision")
	}
	if Root([]string{a}) == a {
		t.Fatal("settle.Root returned raw single leaf without domain separation")
	}
	if Root([]string{"aa", "bbcc"}) == Root([]string{"aabb", "cc"}) {
		t.Fatal("settle.Root suffered variable-length hex split collision")
	}
	if Root(nil) == Root([]string{""}) {
		t.Fatal("settle.Root collided empty slice with single empty string")
	}
}

// TestV202_RestorePrivateEnforces3072BitModulus verifies that settle.RestorePrivate
// accepts 3072-bit PrivateState checkpoints and rejects sub-3072-bit moduli.
func TestV202_RestorePrivateEnforces3072BitModulus(t *testing.T) {
	l := sharedLedger3072(t)
	if _, err := l.SealLock(42); err != nil {
		t.Fatal(err)
	}
	ps := l.PrivateState()
	restored, err := RestorePrivate(ps)
	if err != nil {
		t.Fatalf("RestorePrivate 3072-bit checkpoint: %v", err)
	}
	if !bytes.Equal(restored.PublicModulus(), l.PublicModulus()) {
		t.Fatal("RestorePrivate public modulus mismatch")
	}

	for _, weakBits := range []int{512, 1024, 2048} {
		weakN := testSettleRSAModulusOfBits(t, weakBits)
		bad := PrivateState{
			Key: he.PrivateState{
				N:      weakN.Bytes(),
				Lambda: []byte{1},
				Mu:     []byte{1},
			},
		}
		if _, err := RestorePrivate(bad); err == nil {
			t.Fatalf("RestorePrivate accepted sub-3072-bit (%d-bit) checkpoint", weakBits)
		}
	}
}
