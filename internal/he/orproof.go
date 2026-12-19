package he

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"sync"
)

const (
	bitORDomain        = "github.com/WillBeebe/nexum/v2/he/bit-or-v2\x00"
	bitORRounds        = 8
	maxBitProofBytes   = 128 << 10 // 128 KiB
	bitORBinaryMagicV1 = "NXOR\x01"
)

var bitORDomainBytes = []byte(bitORDomain)

// ErrBitProof indicates a malformed, non-canonical, or mathematically invalid
// CDS94 disjunctive {0,1} Paillier OR-proof.
var ErrBitProof = errors.New("he: invalid bit proof")

// bitORRound is one parallel Cramer-Damgård-Schoenmakers (CDS94) disjunctive
// Sigma round proving c == r^N mod N^2 OR c * g^-1 == r^N mod N^2.
type bitORRound struct {
	A0 []byte `json:"a0"`
	A1 []byte `json:"a1"`
	E0 []byte `json:"e0"`
	E1 []byte `json:"e1"`
	Z0 []byte `json:"z0"`
	Z1 []byte `json:"z1"`
}

// bitORProof binds bitORRounds (8) parallel CDS94 rounds under a single joint
// Fiat-Shamir hash so soundness against an untrusted modulus with smallest
// prime factor p > 65537 is <= (1/65539)^8 < 2^-128.
type bitORProof struct {
	Rounds []bitORRound `json:"rounds"`
}

func (p *Paillier) validPublic() bool {
	return p != nil && p.n != nil && p.n2 != nil && p.g != nil && p.n.Sign() > 0
}

func encodeBitORProofBinaryV1(rounds []bitORRound) ([]byte, error) {
	if len(rounds) != bitORRounds {
		return nil, ErrEnc
	}
	total := len(bitORBinaryMagicV1)
	for _, rd := range rounds {
		if len(rd.E0) != sha256.Size || len(rd.E1) != sha256.Size ||
			!isCanonicalPositive(rd.Z0) || len(rd.Z0) > math.MaxUint16 ||
			!isCanonicalPositive(rd.Z1) || len(rd.Z1) > math.MaxUint16 {
			return nil, ErrEnc
		}
		total += 2*sha256.Size + 4 + len(rd.Z0) + len(rd.Z1)
	}
	if total > maxBitProofBytes {
		return nil, ErrEnc
	}
	buf := make([]byte, total)
	off := copy(buf, bitORBinaryMagicV1)
	for _, rd := range rounds {
		off += copy(buf[off:], rd.E0)
		off += copy(buf[off:], rd.E1)
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(rd.Z0)))
		off += 2
		off += copy(buf[off:], rd.Z0)
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(rd.Z1)))
		off += 2
		off += copy(buf[off:], rd.Z1)
	}
	return buf, nil
}

func decodeBitORProofBinaryV1Into(proof []byte, rounds *[bitORRounds]bitORRound) error {
	if len(proof) <= len(bitORBinaryMagicV1) || len(proof) > maxBitProofBytes ||
		string(proof[:len(bitORBinaryMagicV1)]) != bitORBinaryMagicV1 {
		return ErrBitProof
	}
	off := len(bitORBinaryMagicV1)
	for i := 0; i < bitORRounds; i++ {
		if off+2*sha256.Size+4 > len(proof) {
			return ErrBitProof
		}
		e0 := proof[off : off+sha256.Size]
		off += sha256.Size
		e1 := proof[off : off+sha256.Size]
		off += sha256.Size

		z0Len := int(binary.BigEndian.Uint16(proof[off : off+2]))
		off += 2
		if z0Len == 0 || off+z0Len+2 > len(proof) {
			return ErrBitProof
		}
		z0 := proof[off : off+z0Len]
		off += z0Len
		if !isCanonicalPositive(z0) {
			return ErrBitProof
		}

		z1Len := int(binary.BigEndian.Uint16(proof[off : off+2]))
		off += 2
		if z1Len == 0 || off+z1Len > len(proof) {
			return ErrBitProof
		}
		z1 := proof[off : off+z1Len]
		off += z1Len
		if !isCanonicalPositive(z1) {
			return ErrBitProof
		}

		rounds[i] = bitORRound{
			E0: e0,
			E1: e1,
			Z0: z0,
			Z1: z1,
		}
	}
	if off != len(proof) {
		return ErrBitProof
	}
	return nil
}

func decodeBitORProofBinaryV1(proof []byte) (bitORProof, error) {
	var raw [bitORRounds]bitORRound
	if err := decodeBitORProofBinaryV1Into(proof, &raw); err != nil {
		return bitORProof{}, err
	}
	rounds := make([]bitORRound, bitORRounds)
	for i := 0; i < bitORRounds; i++ {
		rounds[i] = bitORRound{
			E0: bytes.Clone(raw[i].E0),
			E1: bytes.Clone(raw[i].E1),
			Z0: bytes.Clone(raw[i].Z0),
			Z1: bytes.Clone(raw[i].Z1),
		}
	}
	return bitORProof{Rounds: rounds}, nil
}

func decodeBitORProof(proof []byte) (bitORProof, bool, error) {
	if len(proof) < 2 || len(proof) > maxBitProofBytes {
		return bitORProof{}, false, ErrBitProof
	}
	if proof[0] == '{' {
		if proof[len(proof)-1] != '}' {
			return bitORProof{}, false, ErrBitProof
		}
		var pf bitORProof
		dec := json.NewDecoder(bytes.NewReader(proof))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&pf); err != nil {
			return bitORProof{}, false, ErrBitProof
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return bitORProof{}, false, ErrBitProof
		}
		if len(pf.Rounds) != bitORRounds {
			return bitORProof{}, false, ErrBitProof
		}
		return pf, false, nil
	}
	if len(proof) >= len(bitORBinaryMagicV1) && string(proof[:len(bitORBinaryMagicV1)]) == bitORBinaryMagicV1 {
		pf, err := decodeBitORProofBinaryV1(proof)
		if err != nil {
			return bitORProof{}, false, err
		}
		return pf, true, nil
	}
	return bitORProof{}, false, ErrBitProof
}

func bitORChallenges(mod *big.Int, domain, ct []byte, a0s, a1s [][]byte) [bitORRounds][sha256.Size]byte {
	var nBufVal byteBuf
	return bitORChallengesInto(bigIntBytesInto(mod, &nBufVal), domain, ct, a0s, a1s)
}

func bitORChallengesInto(modBytes, domain, ct []byte, a0s, a1s [][]byte) [bitORRounds][sha256.Size]byte {
	return bitORChallengesIntoWithScratch(modBytes, domain, ct, a0s, a1s, nil)
}

func bitORChallengesIntoWithScratch(modBytes, domain, ct []byte, a0s, a1s [][]byte, sp *scratchPool) [bitORRounds][sha256.Size]byte {
	hs := sp.acquireSha256Hasher()
	defer sp.releaseSha256Hasher(hs)

	hs.h.Write(bitORDomainBytes)
	hs.writeLenFramed(modBytes)
	hs.writeLenFramed(domain)
	hs.writeLenFramed(ct)
	for i := 0; i < bitORRounds; i++ {
		hs.writeLenFramed(a0s[i])
		hs.writeLenFramed(a1s[i])
	}
	hs.sumTo(hs.rootBuf[:0])

	var out [bitORRounds][sha256.Size]byte
	for i := 0; i < bitORRounds; i++ {
		hs.h.Reset()
		hs.h.Write(bitORDomainBytes)
		hs.h.Write(hs.rootBuf[:])
		hs.writeUint32(uint32(i))
		copy(out[i][:], hs.sumTo(hs.sumBuf[:0]))
	}
	return out
}

// EncryptBitWithR encrypts bit in {0, 1} using a fresh random unit r in Z_N*,
// returning the canonical ciphertext bytes and r. Works on public-key-only
// *Paillier instances from FromPublic.
func (p *Paillier) EncryptBitWithR(bit int) (ct []byte, r *big.Int, err error) {
	if !p.validPublic() || (bit != 0 && bit != 1) {
		return nil, nil, ErrEnc
	}
	r, err = randomUnit(p.n)
	if err != nil {
		return nil, nil, ErrEnc
	}
	mBig := bigZero
	if bit == 1 {
		mBig = bigOne
	}
	ct, err = p.EncryptWithR(mBig, r)
	if err != nil {
		return nil, nil, err
	}
	return ct, r, nil
}

// MulUnits multiplies two Paillier blinding factors modulo N.
func (p *Paillier) MulUnits(r1, r2 *big.Int) *big.Int {
	if !p.validPublic() || r1 == nil || r2 == nil {
		return nil
	}
	out := new(big.Int).Mul(r1, r2)
	out.Mod(out, p.n)
	return out
}

// Scale computes homomorphic scalar multiplication ct^scalar mod N^2, validating
// ct as a canonical unit in Z_{N^2}* and returning canonical positive bytes.
// For scalar == 0, Scale returns []byte{1} (E(0; r=1)).
func (p *Paillier) Scale(ct []byte, scalar uint64) ([]byte, error) {
	if !p.validPublic() || !isCanonicalPositive(ct) {
		return nil, ErrAdd
	}
	_, n2Len := p.modulusByteLens()
	if len(ct) > n2Len {
		return nil, ErrAdd
	}
	c := acquireBigInt()
	defer releaseBigInt(c)
	c.SetBytes(ct)
	if !unitN2(c, p.n, p.n2) {
		return nil, ErrAdd
	}
	if scalar == 0 {
		return []byte{1}, nil
	}
	exp := acquireBigInt()
	defer releaseBigInt(exp)
	exp.SetUint64(scalar)
	out := acquireBigInt()
	defer releaseBigInt(out)
	out.Exp(c, exp, p.n2)
	return out.Bytes(), nil
}

// ProveBit builds a compact binary-encoded bitORRounds-parallel CDS94
// non-interactive zero-knowledge OR-proof bound under one joint Fiat-Shamir
// challenge that ct encrypts bit in {0, 1} with randomness r under domain
// separation bytes. Works on public-key-only *Paillier instances from FromPublic.
func (p *Paillier) ProveBit(ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	return p.proveBitWithScratch(ct, r, bit, domain, p.privateScratch())
}

func (p *Paillier) proveBitWithScratch(ct, r *big.Int, bit int, domain []byte, sp *scratchPool) ([]byte, error) {
	rounds, err := p.proveBitRoundsCore(ct, r, bit, domain, false, sp)
	if err != nil {
		return nil, err
	}
	return encodeBitORProofBinaryV1(rounds)
}

// ProveBitJSON builds the exact same bitORRounds-parallel CDS94 proof encoded
// in the legacy JSON wire format for backward-compatibility testing and interop.
func (p *Paillier) ProveBitJSON(ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	rounds, err := p.proveBitRoundsCore(ct, r, bit, domain, true, p.privateScratch())
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(bitORProof{Rounds: rounds})
	if err != nil {
		return nil, ErrEnc
	}
	return out, nil
}

func (p *Paillier) proveBitRounds(ct, r *big.Int, bit int, domain []byte) ([]bitORRound, error) {
	return p.proveBitRoundsCore(ct, r, bit, domain, true, p.privateScratch())
}

func (p *Paillier) proveBitRoundsCore(ct, r *big.Int, bit int, domain []byte, includeCommitments bool, sp *scratchPool) ([]bitORRound, error) {
	if !p.validPublic() || (bit != 0 && bit != 1) || !unitN2(ct, p.n, p.n2) || !unit(r, p.n) {
		return nil, ErrEnc
	}
	nLen, n2Len := p.modulusByteLens()
	gInv := p.gInverse()
	u0 := sp.acquireBigInt()
	defer sp.releaseBigInt(u0)
	u0.Set(ct)
	u1 := sp.acquireBigInt()
	defer sp.releaseBigInt(u1)
	u1.Mul(ct, gInv)
	u1.Mod(u1, p.n2)
	u := [2]*big.Int{u0, u1}

	// Ensure witness (ct, r) matches claimed branch before emitting a proof.
	witnessCheck := sp.acquireBigInt()
	witnessOK := modExp(witnessCheck, r, p.n, p.n2).Cmp(u[bit]) == 0
	sp.releaseBigInt(witnessCheck)
	if !witnessOK {
		return nil, ErrEnc
	}

	sim := 1 - bit
	uSimInv := sp.acquireBigInt()
	defer sp.releaseBigInt(uSimInv)
	if uSimInv.ModInverse(u[sim], p.n2) == nil {
		return nil, ErrEnc
	}
	ctBuf := sp.acquireByteBuf(n2Len)
	defer sp.releaseByteBuf(ctBuf)
	ctBytes := bigIntBytesInto(ct, ctBuf)
	if !isCanonicalPositive(ctBytes) {
		return nil, ErrEnc
	}

	var ws, zSims [bitORRounds]*big.Int
	defer func() {
		for _, w := range ws {
			sp.releaseBigInt(w)
		}
		for _, z := range zSims {
			sp.releaseBigInt(z)
		}
	}()
	var eSims [bitORRounds][sha256.Size]byte
	defer clear(eSims[:])
	for i := 0; i < bitORRounds; i++ {
		w := sp.acquireBigInt()
		if err := randomUnitIntoWithScratch(w, p.n, sp); err != nil {
			sp.releaseBigInt(w)
			return nil, ErrEnc
		}
		zSim := sp.acquireBigInt()
		if err := randomUnitIntoWithScratch(zSim, p.n, sp); err != nil {
			sp.releaseBigInt(w)
			sp.releaseBigInt(zSim)
			return nil, ErrEnc
		}
		if _, err := io.ReadFull(rand.Reader, eSims[i][:]); err != nil {
			sp.releaseBigInt(w)
			sp.releaseBigInt(zSim)
			return nil, ErrEnc
		}
		ws[i] = w
		zSims[i] = zSim
	}

	var a0Bufs, a1Bufs [bitORRounds]*byteBuf
	defer func() {
		for _, bb := range a0Bufs {
			sp.releaseByteBuf(bb)
		}
		for _, bb := range a1Bufs {
			sp.releaseByteBuf(bb)
		}
	}()
	var a0sArr, a1sArr [bitORRounds][]byte
	a0s := a0sArr[:]
	a1s := a1sArr[:]
	var wg sync.WaitGroup
	wg.Add(bitORRounds)
	for i := 0; i < bitORRounds; i++ {
		go func(idx int) {
			defer wg.Done()
			aReal := sp.acquireBigInt()
			eSim := sp.acquireBigInt()
			aSim := sp.acquireBigInt()
			zPow := sp.acquireBigInt()
			defer func() {
				sp.releaseBigInt(aReal)
				sp.releaseBigInt(eSim)
				sp.releaseBigInt(aSim)
				sp.releaseBigInt(zPow)
			}()

			modExp(aReal, ws[idx], p.n, p.n2)
			eSim.SetBytes(eSims[idx][:])
			modExp(aSim, uSimInv, eSim, p.n2)
			modExp(zPow, zSims[idx], p.n, p.n2)
			aSim.Mul(aSim, zPow)
			aSim.Mod(aSim, p.n2)

			var a [2]*big.Int
			a[bit] = aReal
			a[sim] = aSim

			b0 := sp.acquireByteBuf(n2Len)
			b1 := sp.acquireByteBuf(n2Len)
			a0Bufs[idx] = b0
			a1Bufs[idx] = b1
			a0s[idx] = bigIntBytesInto(a[0], b0)
			a1s[idx] = bigIntBytesInto(a[1], b1)
		}(i)
	}
	wg.Wait()

	for i := 0; i < bitORRounds; i++ {
		if !isCanonicalPositive(a0s[i]) || !isCanonicalPositive(a1s[i]) {
			return nil, ErrEnc
		}
	}

	nBuf := sp.acquireByteBuf(nLen)
	defer sp.releaseByteBuf(nBuf)
	challenges := bitORChallengesIntoWithScratch(p.modulusBytes(nBuf), domain, ctBytes, a0s, a1s, sp)

	rounds := make([]bitORRound, bitORRounds)
	eReal := sp.acquireBigInt()
	defer sp.releaseBigInt(eReal)
	zReal := sp.acquireBigInt()
	defer sp.releaseBigInt(zReal)

	for i := 0; i < bitORRounds; i++ {
		eSimBytes := make([]byte, sha256.Size)
		copy(eSimBytes, eSims[i][:])
		eRealBytes := make([]byte, sha256.Size)
		for j := range eRealBytes {
			eRealBytes[j] = challenges[i][j] ^ eSims[i][j]
		}
		var e [2][]byte
		e[sim] = eSimBytes
		e[bit] = eRealBytes

		eReal.SetBytes(eRealBytes)
		modExp(zReal, r, eReal, p.n)
		zReal.Mul(zReal, ws[i])
		zReal.Mod(zReal, p.n)
		// Since r and ws[i] are validated units mod n, zReal is guaranteed in Z_n*;
		// only bounds check is needed.
		if zReal.Sign() <= 0 || zReal.Cmp(p.n) >= 0 {
			clear(eSimBytes)
			clear(eRealBytes)
			return nil, ErrEnc
		}
		var z [2]*big.Int
		z[sim] = zSims[i]
		z[bit] = zReal

		var a0Out, a1Out []byte
		if includeCommitments {
			a0Out = bytes.Clone(a0s[i])
			a1Out = bytes.Clone(a1s[i])
		}
		rounds[i] = bitORRound{
			A0: a0Out,
			A1: a1Out,
			E0: e[0],
			E1: e[1],
			Z0: z[0].Bytes(),
			Z1: z[1].Bytes(),
		}
	}

	return rounds, nil
}

// VerifyBit verifies a bitORRounds-parallel CDS94 disjunctive {0,1} Paillier
// OR-proof against canonical ciphertext ct and domain separation bytes using
// only the public key, parallelizing its 8 rounds across goroutines.
func (p *Paillier) VerifyBit(ct []byte, proof []byte, domain []byte) error {
	return p.verifyBit(ct, proof, domain, true)
}

// VerifyBitSeq verifies the exact same 8-round CDS94 disjunctive {0,1} Paillier
// OR-proof sequentially without spawning nested goroutines. Callers running
// inside an outer parallel worker pool should use VerifyBitSeq to avoid
// goroutine oversubscription.
func (p *Paillier) VerifyBitSeq(ct []byte, proof []byte, domain []byte) error {
	return p.verifyBit(ct, proof, domain, false)
}

func (p *Paillier) verifyBit(ct []byte, proof []byte, domain []byte, parallel bool) error {
	if !p.validPublic() {
		return ErrBitProof
	}
	nLen, n2Len := p.modulusByteLens()
	if !isCanonicalPositive(ct) || len(ct) > n2Len {
		return ErrBitProof
	}

	// Fast zero-copy path for binary NXOR01 proofs.
	if len(proof) >= len(bitORBinaryMagicV1) && len(proof) <= maxBitProofBytes &&
		string(proof[:len(bitORBinaryMagicV1)]) == bitORBinaryMagicV1 {
		var rounds [bitORRounds]bitORRound
		if err := decodeBitORProofBinaryV1Into(proof, &rounds); err != nil {
			return err
		}
		c := acquireBigInt()
		defer releaseBigInt(c)
		c.SetBytes(ct)
		// Bounds check here; verifyCompressedBitRounds checks unit membership of both
		// u0=c and u1=c*g^-1 mod n^2 in one simultaneous ModInverse(u0*u1, n^2).
		if c.Sign() <= 0 || c.Cmp(p.n2) >= 0 {
			return ErrBitProof
		}
		return p.verifyCompressedBitRounds(c, ct, rounds[:], domain, nLen, n2Len, parallel)
	}

	c := acquireBigInt()
	defer releaseBigInt(c)
	c.SetBytes(ct)
	if !unitN2(c, p.n, p.n2) {
		return ErrBitProof
	}
	pf, compressed, err := decodeBitORProof(proof)
	if err != nil {
		return err
	}
	if compressed {
		return p.verifyCompressedBitRounds(c, ct, pf.Rounds, domain, nLen, n2Len, parallel)
	}

	var a0BytesArr, a1BytesArr [bitORRounds][]byte
	a0Bytes := a0BytesArr[:]
	a1Bytes := a1BytesArr[:]
	var a0s, a1s, z0s, z1s [bitORRounds]*big.Int
	defer func() {
		for _, x := range a0s {
			releaseBigInt(x)
		}
		for _, x := range a1s {
			releaseBigInt(x)
		}
		for _, x := range z0s {
			releaseBigInt(x)
		}
		for _, x := range z1s {
			releaseBigInt(x)
		}
	}()

	for i, rd := range pf.Rounds {
		if !isCanonicalPositive(rd.A0) || len(rd.A0) > n2Len ||
			!isCanonicalPositive(rd.A1) || len(rd.A1) > n2Len ||
			!isCanonicalPositive(rd.Z0) || len(rd.Z0) > nLen ||
			!isCanonicalPositive(rd.Z1) || len(rd.Z1) > nLen {
			return ErrBitProof
		}
		if len(rd.E0) != sha256.Size || len(rd.E1) != sha256.Size {
			return ErrBitProof
		}
		a0 := acquireBigInt()
		a0.SetBytes(rd.A0)
		a1 := acquireBigInt()
		a1.SetBytes(rd.A1)
		z0 := acquireBigInt()
		z0.SetBytes(rd.Z0)
		z1 := acquireBigInt()
		z1.SetBytes(rd.Z1)
		if !unitN2(a0, p.n, p.n2) || !unitN2(a1, p.n, p.n2) || !unit(z0, p.n) || !unit(z1, p.n) {
			releaseBigInt(a0)
			releaseBigInt(a1)
			releaseBigInt(z0)
			releaseBigInt(z1)
			return ErrBitProof
		}
		a0Bytes[i] = rd.A0
		a1Bytes[i] = rd.A1
		a0s[i] = a0
		a1s[i] = a1
		z0s[i] = z0
		z1s[i] = z1
	}

	nBuf := acquireByteBuf(nLen)
	defer releaseByteBuf(nBuf)
	expected := bitORChallengesInto(p.modulusBytes(nBuf), domain, ct, a0Bytes, a1Bytes)

	var xor [sha256.Size]byte
	for i, rd := range pf.Rounds {
		for j := range xor {
			xor[j] = rd.E0[j] ^ rd.E1[j]
		}
		if subtle.ConstantTimeCompare(xor[:], expected[i][:]) != 1 {
			return ErrBitProof
		}
	}

	gInv := p.gInverse()
	u0 := c
	u1 := acquireBigInt()
	defer releaseBigInt(u1)
	u1.Mul(c, gInv)
	u1.Mod(u1, p.n2)

	if !parallel {
		eTmp := acquireBigInt()
		lhs := acquireBigInt()
		rhs := acquireBigInt()
		defer func() {
			releaseBigInt(eTmp)
			releaseBigInt(lhs)
			releaseBigInt(rhs)
		}()
		for i := 0; i < bitORRounds; i++ {
			rd := pf.Rounds[i]
			eTmp.SetBytes(rd.E0)
			if !verifyORBranchWith(p.n, p.n2, u0, a0s[i], eTmp, z0s[i], lhs, rhs) {
				return ErrBitProof
			}
			eTmp.SetBytes(rd.E1)
			if !verifyORBranchWith(p.n, p.n2, u1, a1s[i], eTmp, z1s[i], lhs, rhs) {
				return ErrBitProof
			}
		}
		return nil
	}

	var roundOK [bitORRounds]bool
	var wg sync.WaitGroup
	wg.Add(bitORRounds)
	for i := 0; i < bitORRounds; i++ {
		go func(idx int) {
			defer wg.Done()
			eTmp := acquireBigInt()
			lhs := acquireBigInt()
			rhs := acquireBigInt()
			defer func() {
				releaseBigInt(eTmp)
				releaseBigInt(lhs)
				releaseBigInt(rhs)
			}()
			rd := pf.Rounds[idx]
			eTmp.SetBytes(rd.E0)
			if !verifyORBranchWith(p.n, p.n2, u0, a0s[idx], eTmp, z0s[idx], lhs, rhs) {
				return
			}
			eTmp.SetBytes(rd.E1)
			if !verifyORBranchWith(p.n, p.n2, u1, a1s[idx], eTmp, z1s[idx], lhs, rhs) {
				return
			}
			roundOK[idx] = true
		}(i)
	}
	wg.Wait()

	for _, ok := range roundOK {
		if !ok {
			return ErrBitProof
		}
	}
	return nil
}

func (p *Paillier) verifyCompressedBit(c *big.Int, ct []byte, pf bitORProof, domain []byte, nLen, n2Len int, parallel bool) error {
	return p.verifyCompressedBitRounds(c, ct, pf.Rounds, domain, nLen, n2Len, parallel)
}

func (p *Paillier) verifyCompressedBitRounds(c *big.Int, ct []byte, rounds []bitORRound, domain []byte, nLen, n2Len int, parallel bool) error {
	if len(rounds) != bitORRounds || c == nil || c.Sign() <= 0 || c.Cmp(p.n2) >= 0 {
		return ErrBitProof
	}
	var z0s, z1s, e0s, e1s [bitORRounds]*big.Int
	defer func() {
		for _, x := range z0s {
			releaseBigInt(x)
		}
		for _, x := range z1s {
			releaseBigInt(x)
		}
		for _, x := range e0s {
			releaseBigInt(x)
		}
		for _, x := range e1s {
			releaseBigInt(x)
		}
	}()

	g := acquireBigInt()
	defer releaseBigInt(g)
	for i, rd := range rounds {
		if !isCanonicalPositive(rd.Z0) || len(rd.Z0) > nLen ||
			!isCanonicalPositive(rd.Z1) || len(rd.Z1) > nLen {
			return ErrBitProof
		}
		if len(rd.E0) != sha256.Size || len(rd.E1) != sha256.Size {
			return ErrBitProof
		}
		z0 := acquireBigInt()
		z0.SetBytes(rd.Z0)
		z1 := acquireBigInt()
		z1.SetBytes(rd.Z1)
		if z0.Sign() <= 0 || z0.Cmp(p.n) >= 0 || z1.Sign() <= 0 || z1.Cmp(p.n) >= 0 ||
			g.GCD(nil, nil, z0, p.n).Cmp(bigOne) != 0 ||
			g.GCD(nil, nil, z1, p.n).Cmp(bigOne) != 0 {
			releaseBigInt(z0)
			releaseBigInt(z1)
			return ErrBitProof
		}
		e0 := acquireBigInt()
		e0.SetBytes(rd.E0)
		e1 := acquireBigInt()
		e1.SetBytes(rd.E1)
		z0s[i] = z0
		z1s[i] = z1
		e0s[i] = e0
		e1s[i] = e1
	}

	gInv := p.gInverse()
	u0 := c
	u1 := acquireBigInt()
	defer releaseBigInt(u1)
	u1.Mul(c, gInv)
	u1.Mod(u1, p.n2)
	if u0.Sign() <= 0 || u1.Sign() <= 0 {
		return ErrBitProof
	}
	// Montgomery simultaneous inversion: compute (u0 * u1)^-1 mod N^2 once
	// instead of two independent 6144-bit ModInverse calls. Since Z/N^2Z is
	// commutative, gcd(u0*u1 mod N^2, N^2) == 1 iff both u0 and u1 are units.
	prod := acquireBigInt()
	defer releaseBigInt(prod)
	prod.Mul(u0, u1)
	prod.Mod(prod, p.n2)
	if prod.Sign() <= 0 {
		return ErrBitProof
	}
	inv := acquireBigInt()
	defer releaseBigInt(inv)
	if inv.ModInverse(prod, p.n2) == nil {
		return ErrBitProof
	}
	u0Inv := acquireBigInt()
	defer releaseBigInt(u0Inv)
	u0Inv.Mul(inv, u1)
	u0Inv.Mod(u0Inv, p.n2)
	u1Inv := acquireBigInt()
	defer releaseBigInt(u1Inv)
	u1Inv.Mul(inv, u0)
	u1Inv.Mod(u1Inv, p.n2)

	var a0Bufs, a1Bufs [bitORRounds]*byteBuf
	defer func() {
		for _, bb := range a0Bufs {
			releaseByteBuf(bb)
		}
		for _, bb := range a1Bufs {
			releaseByteBuf(bb)
		}
	}()
	var a0BytesArr, a1BytesArr [bitORRounds][]byte
	a0Bytes := a0BytesArr[:]
	a1Bytes := a1BytesArr[:]

	if !parallel {
		zn := acquireBigInt()
		ue := acquireBigInt()
		a := acquireBigInt()
		defer func() {
			releaseBigInt(zn)
			releaseBigInt(ue)
			releaseBigInt(a)
		}()
		for i := 0; i < bitORRounds; i++ {
			b0 := acquireByteBuf(n2Len)
			a0Bufs[i] = b0
			a0b, ok0 := reconstructORCommitmentInto(p.n, p.n2, n2Len, u0Inv, e0s[i], z0s[i], zn, ue, a, b0)
			if !ok0 {
				return ErrBitProof
			}
			b1 := acquireByteBuf(n2Len)
			a1Bufs[i] = b1
			a1b, ok1 := reconstructORCommitmentInto(p.n, p.n2, n2Len, u1Inv, e1s[i], z1s[i], zn, ue, a, b1)
			if !ok1 {
				return ErrBitProof
			}
			a0Bytes[i] = a0b
			a1Bytes[i] = a1b
		}
	} else {
		var roundOK [bitORRounds]bool
		var wg sync.WaitGroup
		wg.Add(bitORRounds)
		for i := 0; i < bitORRounds; i++ {
			go func(idx int) {
				defer wg.Done()
				zn := acquireBigInt()
				ue := acquireBigInt()
				a := acquireBigInt()
				defer func() {
					releaseBigInt(zn)
					releaseBigInt(ue)
					releaseBigInt(a)
				}()
				b0 := acquireByteBuf(n2Len)
				a0Bufs[idx] = b0
				a0b, ok0 := reconstructORCommitmentInto(p.n, p.n2, n2Len, u0Inv, e0s[idx], z0s[idx], zn, ue, a, b0)
				if !ok0 {
					return
				}
				b1 := acquireByteBuf(n2Len)
				a1Bufs[idx] = b1
				a1b, ok1 := reconstructORCommitmentInto(p.n, p.n2, n2Len, u1Inv, e1s[idx], z1s[idx], zn, ue, a, b1)
				if !ok1 {
					return
				}
				a0Bytes[idx] = a0b
				a1Bytes[idx] = a1b
				roundOK[idx] = true
			}(i)
		}
		wg.Wait()
		for _, ok := range roundOK {
			if !ok {
				return ErrBitProof
			}
		}
	}

	nBuf := acquireByteBuf(nLen)
	defer releaseByteBuf(nBuf)
	expected := bitORChallengesInto(p.modulusBytes(nBuf), domain, ct, a0Bytes, a1Bytes)

	var xor [sha256.Size]byte
	for i, rd := range rounds {
		for j := range xor {
			xor[j] = rd.E0[j] ^ rd.E1[j]
		}
		if subtle.ConstantTimeCompare(xor[:], expected[i][:]) != 1 {
			return ErrBitProof
		}
	}
	return nil
}

func reconstructORCommitment(n, n2 *big.Int, n2Len int, uInv, e, z *big.Int) ([]byte, bool) {
	var zn, ue, a big.Int
	var out byteBuf
	ab, ok := reconstructORCommitmentInto(n, n2, n2Len, uInv, e, z, &zn, &ue, &a, &out)
	if !ok {
		return nil, false
	}
	return bytes.Clone(ab), true
}

// reconstructORCommitmentInto computes a = z^n * uInv^e mod n^2.
// Because caller has already validated gcd(z, n) == 1 (hence gcd(z, n^2) == 1)
// and uInv invertible mod n^2, a is mathematically guaranteed to be a unit in
// Z_{n^2}*; a redundant 6144-bit GCD check on a is omitted.
func reconstructORCommitmentInto(n, n2 *big.Int, n2Len int, uInv, e, z, zn, ue, a *big.Int, outBuf *byteBuf) ([]byte, bool) {
	zn.Exp(z, n, n2)
	ue.Exp(uInv, e, n2)
	a.Mul(zn, ue)
	a.Mod(a, n2)
	if a.Sign() <= 0 || a.Cmp(n2) >= 0 {
		return nil, false
	}
	ab := bigIntBytesInto(a, outBuf)
	if !isCanonicalPositive(ab) || len(ab) > n2Len {
		return nil, false
	}
	return ab, true
}

func verifyORBranch(n, n2, u, a, e, z *big.Int) bool {
	var lhs, rhs big.Int
	return verifyORBranchWith(n, n2, u, a, e, z, &lhs, &rhs)
}

func verifyORBranchWith(n, n2, u, a, e, z, lhs, rhs *big.Int) bool {
	lhs.Exp(z, n, n2)
	rhs.Exp(u, e, n2)
	rhs.Mul(rhs, a)
	rhs.Mod(rhs, n2)
	return lhs.Cmp(rhs) == 0
}

// DecryptAndProve decrypts a ciphertext with the private key and returns its
// plaintext together with a GMR-backed ProveEqual transcript for that aggregate
// ciphertext without needing the caller to supply the encryption randomness.
func (p *Paillier) DecryptAndProve(ct []byte) (*big.Int, []byte, error) {
	return p.decryptAndProveWithScratch(ct, p.privateScratch())
}

func (p *Paillier) decryptAndProveWithScratch(ct []byte, sp *scratchPool) (*big.Int, []byte, error) {
	if p == nil {
		return nil, nil, ErrDec
	}
	if !p.beginPrivateBorrow() {
		if p.IsWiped() {
			return nil, nil, fmt.Errorf("%w: %w", ErrDec, ErrKeyWiped)
		}
		return nil, nil, ErrDec
	}
	defer p.endPrivateBorrow()

	if !p.validPublic() || p.lambda == nil || p.mu == nil {
		return nil, nil, ErrDec
	}
	m, err := p.decryptBorrowed(ct, sp)
	if err != nil {
		return nil, nil, err
	}
	c := sp.acquireBigInt()
	defer sp.releaseBigInt(c)
	c.SetBytes(ct)
	gminv := sp.acquireBigInt()
	defer sp.releaseBigInt(gminv)
	p.powGInvInto(gminv, m)
	u := sp.acquireBigInt()
	defer sp.releaseBigInt(u)
	u.Mul(c, gminv)
	u.Mod(u, p.n2)
	rBase := sp.acquireBigInt()
	defer sp.releaseBigInt(rBase)
	rBase.Mod(u, p.n)
	if _, _, gmrErr := p.getPrivateGMR(); gmrErr != nil || p.gmrPrivDN == nil {
		return nil, nil, ErrDec
	}
	r := sp.acquireBigInt()
	defer sp.releaseBigInt(r)
	modExp(r, rBase, p.gmrPrivDN, p.n)
	if !unit(r, p.n) {
		return nil, nil, ErrDec
	}
	check, err := p.encryptWithRScratch(m, r, sp)
	if err != nil || !bytes.Equal(check, ct) {
		return nil, nil, ErrDec
	}
	proof, err := p.proveEqualBorrowed(ct, m, r, sp)
	if err != nil {
		return nil, nil, err
	}
	return m, proof, nil
}
