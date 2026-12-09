package he

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"slices"
	"testing"
)

func TestORProofHonestAndPublicKeyOnly(t *testing.T) {
	priv, err := NewPaillier(2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := FromPublic(priv.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	domain := []byte("accord-1|voter-1|opt-a|approve")
	for _, bit := range []int{0, 1} {
		ct, r, err := pub.EncryptBitWithR(bit)
		if err != nil {
			t.Fatalf("EncryptBitWithR(%d): %v", bit, err)
		}
		proof, err := pub.ProveBit(new(big.Int).SetBytes(ct), r, bit, domain)
		if err != nil {
			t.Fatalf("ProveBit(%d): %v", bit, err)
		}
		if err := pub.VerifyBit(ct, proof, domain); err != nil {
			t.Fatalf("VerifyBit(%d): %v", bit, err)
		}
		dec, err := priv.Decrypt(ct)
		if err != nil || dec.Int64() != int64(bit) {
			t.Fatalf("Decrypt(%d) = %v, %v", bit, dec, err)
		}
	}

	// Wrong claimed bit or invalid bit fails in both EncryptBitWithR and ProveBit.
	if _, _, err := pub.EncryptBitWithR(2); err == nil {
		t.Fatal("EncryptBitWithR accepted bit=2")
	}
	if _, _, err := pub.EncryptBitWithR(-1); err == nil {
		t.Fatal("EncryptBitWithR accepted bit=-1")
	}
	ct0, r0, err := pub.EncryptBitWithR(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pub.ProveBit(new(big.Int).SetBytes(ct0), r0, 1, domain); err == nil {
		t.Fatal("ProveBit accepted mismatched bit=1 for bit=0 ciphertext")
	}
}

func TestORProofRejectsNonBitsNonUnitsMalleationAndDomainReplay(t *testing.T) {
	priv, err := NewPaillier(2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := FromPublic(priv.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	domain := []byte("accord-1|voter-1|opt-a|approve")

	// Encrypt 2 (e.g. approve+dissent=2) — ProveBit must reject and forged proof must fail.
	rA := big.NewInt(11)
	rD := big.NewInt(17)
	ctA, err := pub.EncryptWithR(big.NewInt(1), rA)
	if err != nil {
		t.Fatal(err)
	}
	ctD, err := pub.EncryptWithR(big.NewInt(1), rD)
	if err != nil {
		t.Fatal(err)
	}
	ctSum, err := pub.Add(ctA, ctD)
	if err != nil {
		t.Fatal(err)
	}
	rProd := pub.MulUnits(rA, rD)
	for _, claimed := range []int{0, 1, 2} {
		if _, err := pub.ProveBit(new(big.Int).SetBytes(ctSum), rProd, claimed, domain); err == nil {
			t.Fatalf("ProveBit succeeded on sum=2 for claimed=%d", claimed)
		}
	}

	// Valid proof fails on different domain, tampered ciphertext, or tampered proof fields.
	ct1, r1, err := pub.EncryptBitWithR(1)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := pub.ProveBit(new(big.Int).SetBytes(ct1), r1, 1, domain)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.VerifyBit(ct1, proof, []byte("accord-1|voter-2|opt-a|approve")); err == nil {
		t.Fatal("VerifyBit accepted cross-domain replay")
	}

	// Non-canonical leading-zero ciphertext and non-units rejected.
	if err := pub.VerifyBit(append([]byte{0}, ct1...), proof, domain); err == nil {
		t.Fatal("VerifyBit accepted leading-zero ciphertext")
	}
	for _, badCT := range [][]byte{nil, {}, {0}, priv.N().Bytes(), priv.n2.Bytes()} {
		if err := pub.VerifyBit(badCT, proof, domain); err == nil {
			t.Fatalf("VerifyBit accepted bad ciphertext %x", badCT)
		}
	}

	// Legacy JSON proof also verifies via decodeBitORProof backward-compat path,
	// and is used to exercise every legacy JSON malleation case below.
	jsonProof, err := pub.ProveBitJSON(new(big.Int).SetBytes(ct1), r1, 1, domain)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.VerifyBit(ct1, jsonProof, domain); err != nil {
		t.Fatalf("VerifyBit(legacy JSON): %v", err)
	}
	if err := pub.VerifyBitSeq(ct1, jsonProof, domain); err != nil {
		t.Fatalf("VerifyBitSeq(legacy JSON): %v", err)
	}

	var pf bitORProof
	if err := json.Unmarshal(jsonProof, &pf); err != nil {
		t.Fatal(err)
	}
	if len(pf.Rounds) != bitORRounds {
		t.Fatalf("expected %d rounds, got %d", bitORRounds, len(pf.Rounds))
	}
	clonePF := func() bitORProof {
		out := bitORProof{Rounds: make([]bitORRound, len(pf.Rounds))}
		for i, rd := range pf.Rounds {
			out.Rounds[i] = bitORRound{
				A0: slices.Clone(rd.A0),
				A1: slices.Clone(rd.A1),
				E0: slices.Clone(rd.E0),
				E1: slices.Clone(rd.E1),
				Z0: slices.Clone(rd.Z0),
				Z1: slices.Clone(rd.Z1),
			}
		}
		return out
	}

	malformed := []struct {
		name string
		raw  []byte
	}{
		{"bin_leading_space", append([]byte{' '}, proof...)},
		{"bin_trailing_byte", append(bytes.Clone(proof), 0x00)},
		{"bin_truncated_1", bytes.Clone(proof[:len(proof)-1])},
		{"bin_truncated_header", []byte("NXOR")},
		{"bin_bad_version", func() []byte { b := bytes.Clone(proof); b[4] = 0x02; return b }()},
		{"bin_bad_magic", func() []byte { b := bytes.Clone(proof); b[0] = 'X'; return b }()},
		{"bin_flipped_e0", func() []byte { b := bytes.Clone(proof); b[len(bitORBinaryMagicV1)] ^= 0x01; return b }()},
		{"bin_flipped_z0", func() []byte { b := bytes.Clone(proof); b[len(bitORBinaryMagicV1)+66] ^= 0x01; return b }()},
		{"bin_zero_z0_len", func() []byte {
			b := bytes.Clone(proof)
			binary.BigEndian.PutUint16(b[len(bitORBinaryMagicV1)+64:len(bitORBinaryMagicV1)+66], 0)
			return b
		}()},
		{"bin_leading_zero_z0", func() []byte {
			b := bytes.Clone(proof)
			b[len(bitORBinaryMagicV1)+66] = 0
			return b
		}()},
		{"bin_oversized", append([]byte(bitORBinaryMagicV1), bytes.Repeat([]byte{0x01}, maxBitProofBytes)...)},
		{"json_leading_space", append([]byte{' '}, jsonProof...)},
		{"json_trailing_space", append(bytes.Clone(jsonProof), ' ')},
		{"json_trailing_obj", append(bytes.Clone(jsonProof), []byte("{}")...)},
		{"unknown_field", func() []byte {
			b, _ := json.Marshal(struct {
				bitORProof
				Extra string `json:"extra"`
			}{bitORProof: pf, Extra: "x"})
			return b
		}()},
		{"too_few_rounds", func() []byte {
			c := clonePF()
			c.Rounds = c.Rounds[:bitORRounds-1]
			b, _ := json.Marshal(c)
			return b
		}()},
		{"too_many_rounds", func() []byte {
			c := clonePF()
			c.Rounds = append(c.Rounds, c.Rounds[0])
			b, _ := json.Marshal(c)
			return b
		}()},
		{"duplicated_round_0", func() []byte {
			c := clonePF()
			for i := 1; i < bitORRounds; i++ {
				c.Rounds[i] = c.Rounds[0]
			}
			b, _ := json.Marshal(c)
			return b
		}()},
		{"leading_zero_a0", func() []byte {
			c := clonePF()
			c.Rounds[0].A0 = append([]byte{0}, c.Rounds[0].A0...)
			b, _ := json.Marshal(c)
			return b
		}()},
		{"leading_zero_a1", func() []byte {
			c := clonePF()
			c.Rounds[3].A1 = append([]byte{0}, c.Rounds[3].A1...)
			b, _ := json.Marshal(c)
			return b
		}()},
		{"leading_zero_z0", func() []byte {
			c := clonePF()
			c.Rounds[5].Z0 = append([]byte{0}, c.Rounds[5].Z0...)
			b, _ := json.Marshal(c)
			return b
		}()},
		{"leading_zero_z1", func() []byte {
			c := clonePF()
			c.Rounds[7].Z1 = append([]byte{0}, c.Rounds[7].Z1...)
			b, _ := json.Marshal(c)
			return b
		}()},
		{"nonunit_a0_modulus", func() []byte {
			c := clonePF()
			c.Rounds[2].A0 = priv.N().Bytes()
			b, _ := json.Marshal(c)
			return b
		}()},
		{"nonunit_z0_zero", func() []byte {
			c := clonePF()
			c.Rounds[4].Z0 = []byte{0}
			b, _ := json.Marshal(c)
			return b
		}()},
		{"short_e0", func() []byte {
			c := clonePF()
			c.Rounds[1].E0 = c.Rounds[1].E0[:31]
			b, _ := json.Marshal(c)
			return b
		}()},
		{"long_e1", func() []byte {
			c := clonePF()
			c.Rounds[6].E1 = append(bytes.Clone(c.Rounds[6].E1), 0x01)
			b, _ := json.Marshal(c)
			return b
		}()},
		{"flipped_e0_last_round", func() []byte {
			c := clonePF()
			c.Rounds[bitORRounds-1].E0[0] ^= 0x01
			b, _ := json.Marshal(c)
			return b
		}()},
	}
	for _, tc := range malformed {
		if err := pub.VerifyBit(ct1, tc.raw, domain); err == nil {
			t.Fatalf("VerifyBit accepted malformed proof %s", tc.name)
		}
	}

	// Length-framing collision test on bitORChallenges.
	a0s := make([][]byte, bitORRounds)
	a1s := make([][]byte, bitORRounds)
	for i, rd := range pf.Rounds {
		a0s[i] = rd.A0
		a1s[i] = rd.A1
	}
	c1 := bitORChallenges(priv.n, []byte("ab"), []byte("cd"), a0s, a1s)
	c2 := bitORChallenges(priv.n, []byte("a"), []byte("bcd"), a0s, a1s)
	if c1 == c2 {
		t.Fatal("bitORChallenges collided across (domain, ct) boundary")
	}
	// Joint binding check: mutating round 7's A0 MUST change round 0's challenge!
	a0sMut := slices.Clone(a0s)
	a0sMut[bitORRounds-1] = append(bytes.Clone(a0s[bitORRounds-1]), 0x01)
	c3 := bitORChallenges(priv.n, []byte("ab"), []byte("cd"), a0sMut, a1s)
	if c1[0] == c3[0] {
		t.Fatal("bitORChallenges failed joint binding across rounds")
	}
}

func TestORProofBinaryWireFormatAndSizeReduction(t *testing.T) {
	priv, err := NewPaillier(2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := FromPublic(priv.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	domain := []byte("accord-nx3|voter-1|opt-a|approve")

	for _, bit := range []int{0, 1} {
		ct, r, err := pub.EncryptBitWithR(bit)
		if err != nil {
			t.Fatalf("EncryptBitWithR(%d): %v", bit, err)
		}
		ctBig := new(big.Int).SetBytes(ct)
		rounds, err := pub.proveBitRounds(ctBig, r, bit, domain)
		if err != nil {
			t.Fatalf("proveBitRounds(%d): %v", bit, err)
		}

		binProof, err := encodeBitORProofBinaryV1(rounds)
		if err != nil {
			t.Fatalf("encodeBitORProofBinaryV1(%d): %v", bit, err)
		}
		jsonProof, err := json.Marshal(bitORProof{Rounds: rounds})
		if err != nil {
			t.Fatalf("json.Marshal(%d): %v", bit, err)
		}

		// Header must be non-'{' tag-versioned magic.
		if len(binProof) < len(bitORBinaryMagicV1) || binProof[0] == '{' ||
			string(binProof[:len(bitORBinaryMagicV1)]) != bitORBinaryMagicV1 {
			t.Fatalf("unexpected binary header: %q", binProof[:min(len(binProof), 8)])
		}
		if jsonProof[0] != '{' {
			t.Fatalf("expected legacy JSON proof to start with '{'")
		}

		// Both encodings must verify identically under both VerifyBit and VerifyBitSeq.
		for _, tc := range []struct {
			name string
			raw  []byte
		}{
			{"binary", binProof},
			{"legacy_json", jsonProof},
		} {
			if err := pub.VerifyBit(ct, tc.raw, domain); err != nil {
				t.Fatalf("VerifyBit(%s, bit=%d): %v", tc.name, bit, err)
			}
			if err := pub.VerifyBitSeq(ct, tc.raw, domain); err != nil {
				t.Fatalf("VerifyBitSeq(%s, bit=%d): %v", tc.name, bit, err)
			}
		}

		// ProveBit emits binary and achieves >= 2.5x size reduction vs legacy base64 JSON.
		emittedBin, err := pub.ProveBit(ctBig, r, bit, domain)
		if err != nil {
			t.Fatalf("ProveBit(%d): %v", bit, err)
		}
		emittedJSON, err := pub.ProveBitJSON(ctBig, r, bit, domain)
		if err != nil {
			t.Fatalf("ProveBitJSON(%d): %v", bit, err)
		}
		if err := pub.VerifyBit(ct, emittedBin, domain); err != nil {
			t.Fatalf("VerifyBit(ProveBit, bit=%d): %v", bit, err)
		}
		if err := pub.VerifyBit(ct, emittedJSON, domain); err != nil {
			t.Fatalf("VerifyBit(ProveBitJSON, bit=%d): %v", bit, err)
		}
		ratio := float64(len(emittedJSON)) / float64(len(emittedBin))
		t.Logf("CDS94 bit=%d: binary=%d bytes, legacy_json=%d bytes, reduction=%.2fx", bit, len(emittedBin), len(emittedJSON), ratio)
		if ratio < 2.5 {
			t.Fatalf("binary CDS94 size reduction too small: binary=%d json=%d ratio=%.2fx (want >= 2.5x)", len(emittedBin), len(emittedJSON), ratio)
		}

		// Reconstructed commitments from binary rounds must match full rounds byte-for-byte.
		decoded, compressed, err := decodeBitORProof(binProof)
		if err != nil || !compressed {
			t.Fatalf("decodeBitORProof(binary): compressed=%v err=%v", compressed, err)
		}
		_, n2Len := pub.modulusByteLens()
		u0 := ctBig
		u1 := new(big.Int).Mod(new(big.Int).Mul(ctBig, pub.gInverse()), pub.n2)
		u0Inv := new(big.Int).ModInverse(u0, pub.n2)
		u1Inv := new(big.Int).ModInverse(u1, pub.n2)
		for i, rd := range decoded.Rounds {
			a0, ok0 := reconstructORCommitment(pub.n, pub.n2, n2Len, u0Inv, new(big.Int).SetBytes(rd.E0), new(big.Int).SetBytes(rd.Z0))
			a1, ok1 := reconstructORCommitment(pub.n, pub.n2, n2Len, u1Inv, new(big.Int).SetBytes(rd.E1), new(big.Int).SetBytes(rd.Z1))
			if !ok0 || !ok1 || !bytes.Equal(a0, rounds[i].A0) || !bytes.Equal(a1, rounds[i].A1) {
				t.Fatalf("round %d reconstructed commitments diverged from original rounds", i)
			}
		}

		// Mutating binary round fields (swapped branches, duplicated round 0, non-unit Z0/Z1) must fail.
		swapped := make([]bitORRound, len(rounds))
		copy(swapped, rounds)
		swapped[0] = bitORRound{E0: rounds[0].E1, E1: rounds[0].E0, Z0: rounds[0].Z1, Z1: rounds[0].Z0}
		if raw, err := encodeBitORProofBinaryV1(swapped); err == nil {
			if err := pub.VerifyBit(ct, raw, domain); err == nil {
				t.Fatalf("VerifyBit accepted binary proof with swapped round 0 branches")
			}
		}
		duped := make([]bitORRound, len(rounds))
		for i := range duped {
			duped[i] = rounds[0]
		}
		if raw, err := encodeBitORProofBinaryV1(duped); err == nil {
			if err := pub.VerifyBit(ct, raw, domain); err == nil {
				t.Fatalf("VerifyBit accepted binary proof with duplicated round 0")
			}
		}
		nonUnit := make([]bitORRound, len(rounds))
		copy(nonUnit, rounds)
		nonUnit[4].Z0 = priv.N().Bytes()
		if raw, err := encodeBitORProofBinaryV1(nonUnit); err == nil {
			if err := pub.VerifyBit(ct, raw, domain); err == nil {
				t.Fatalf("VerifyBit accepted binary proof with non-unit Z0=N")
			}
		}
	}
}

func TestScaleAndDecryptAndProve(t *testing.T) {
	priv, err := NewPaillier(2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := FromPublic(priv.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	ct1, _, err := pub.EncryptBitWithR(1)
	if err != nil {
		t.Fatal(err)
	}
	ct0, _, err := pub.EncryptBitWithR(0)
	if err != nil {
		t.Fatal(err)
	}

	// Scale by 0 -> canonical []byte{1} (E(0)).
	zeroScaled, err := pub.Scale(ct1, 0)
	if err != nil {
		t.Fatalf("Scale(0): %v", err)
	}
	if !bytes.Equal(zeroScaled, []byte{1}) {
		t.Fatalf("Scale(0) = %x, want [01]", zeroScaled)
	}

	// Weighted sum: 7*1 + 5*0 = 7.
	s1, err := pub.Scale(ct1, 7)
	if err != nil {
		t.Fatal(err)
	}
	s0, err := pub.Scale(ct0, 5)
	if err != nil {
		t.Fatal(err)
	}
	agg, err := pub.Add(s1, s0)
	if err != nil {
		t.Fatal(err)
	}
	m, eqProof, err := priv.DecryptAndProve(agg)
	if err != nil {
		t.Fatalf("DecryptAndProve: %v", err)
	}
	if m.Uint64() != 7 {
		t.Fatalf("decrypted weighted sum = %s, want 7", m)
	}
	if ok, err := pub.VerifyEqual(agg, m, eqProof); err != nil || !ok {
		t.Fatalf("VerifyEqual(agg, 7): ok=%v err=%v", ok, err)
	}

	// 0-ballot canonical []byte{1} decrypts & proves 0 cleanly.
	m0, eqProof0, err := priv.DecryptAndProve([]byte{1})
	if err != nil {
		t.Fatalf("DecryptAndProve(1): %v", err)
	}
	if m0.Sign() != 0 {
		t.Fatalf("DecryptAndProve(1) = %s, want 0", m0)
	}
	if ok, err := pub.VerifyEqual([]byte{1}, big.NewInt(0), eqProof0); err != nil || !ok {
		t.Fatalf("VerifyEqual(1, 0): ok=%v err=%v", ok, err)
	}

	// Public-only key cannot DecryptAndProve.
	if _, _, err := pub.DecryptAndProve(agg); err == nil {
		t.Fatal("public-only key succeeded DecryptAndProve")
	}

	// Scale rejects non-canonical / non-unit inputs.
	if _, err := pub.Scale(append([]byte{0}, ct1...), 3); err == nil {
		t.Fatal("Scale accepted leading-zero ct")
	}
	if _, err := pub.Scale(priv.N().Bytes(), 3); err == nil {
		t.Fatal("Scale accepted non-unit N")
	}
}
