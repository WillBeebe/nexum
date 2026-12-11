package he

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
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

func decodeBitORProofBinaryV1(proof []byte) (bitORProof, error) {
	if len(proof) <= len(bitORBinaryMagicV1) || len(proof) > maxBitProofBytes ||
		string(proof[:len(bitORBinaryMagicV1)]) != bitORBinaryMagicV1 {
		return bitORProof{}, ErrBitProof
	}
	off := len(bitORBinaryMagicV1)
	rounds := make([]bitORRound, bitORRounds)
	for i := 0; i < bitORRounds; i++ {
		if off+2*sha256.Size+4 > len(proof) {
			return bitORProof{}, ErrBitProof
		}
		e0 := bytes.Clone(proof[off : off+sha256.Size])
		off += sha256.Size
		e1 := bytes.Clone(proof[off : off+sha256.Size])
		off += sha256.Size

		z0Len := int(binary.BigEndian.Uint16(proof[off : off+2]))
		off += 2
		if z0Len == 0 || off+z0Len+2 > len(proof) {
			return bitORProof{}, ErrBitProof
		}
		z0 := bytes.Clone(proof[off : off+z0Len])
		off += z0Len
		if !isCanonicalPositive(z0) {
			return bitORProof{}, ErrBitProof
		}

		z1Len := int(binary.BigEndian.Uint16(proof[off : off+2]))
		off += 2
		if z1Len == 0 || off+z1Len > len(proof) {
			return bitORProof{}, ErrBitProof
		}
		z1 := bytes.Clone(proof[off : off+z1Len])
		off += z1Len
		if !isCanonicalPositive(z1) {
			return bitORProof{}, ErrBitProof
		}

		rounds[i] = bitORRound{
			E0: e0,
			E1: e1,
			Z0: z0,
			Z1: z1,
		}
	}
	if off != len(proof) {
		return bitORProof{}, ErrBitProof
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
	h := sha256.New()
	h.Write([]byte(bitORDomain))
	writeLenFramed(h, mod.Bytes())
	writeLenFramed(h, domain)
	writeLenFramed(h, ct)
	for i := 0; i < bitORRounds; i++ {
		writeLenFramed(h, a0s[i])
		writeLenFramed(h, a1s[i])
	}
	root := h.Sum(nil)

	var out [bitORRounds][sha256.Size]byte
	var idxBuf [4]byte
	for i := 0; i < bitORRounds; i++ {
		binary.BigEndian.PutUint32(idxBuf[:], uint32(i))
		rh := sha256.New()
		rh.Write([]byte(bitORDomain))
		rh.Write(root)
		rh.Write(idxBuf[:])
		copy(out[i][:], rh.Sum(nil))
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
	ct, err = p.EncryptWithR(big.NewInt(int64(bit)), r)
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
	if !p.validPublic() || !isCanonicalPositive(ct) || len(ct) > len(p.n2.Bytes()) {
		return nil, ErrAdd
	}
	c := new(big.Int).SetBytes(ct)
	if !unit(c, p.n2) {
		return nil, ErrAdd
	}
	if scalar == 0 {
		return []byte{1}, nil
	}
	out := new(big.Int).Exp(c, new(big.Int).SetUint64(scalar), p.n2)
	return out.Bytes(), nil
}

// ProveBit builds a compact binary-encoded bitORRounds-parallel CDS94
// non-interactive zero-knowledge OR-proof bound under one joint Fiat-Shamir
// challenge that ct encrypts bit in {0, 1} with randomness r under domain
// separation bytes. Works on public-key-only *Paillier instances from FromPublic.
func (p *Paillier) ProveBit(ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	rounds, err := p.proveBitRounds(ct, r, bit, domain)
	if err != nil {
		return nil, err
	}
	return encodeBitORProofBinaryV1(rounds)
}

// ProveBitJSON builds the exact same bitORRounds-parallel CDS94 proof encoded
// in the legacy JSON wire format for backward-compatibility testing and interop.
func (p *Paillier) ProveBitJSON(ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	rounds, err := p.proveBitRounds(ct, r, bit, domain)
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
	if !p.validPublic() || (bit != 0 && bit != 1) || !unit(ct, p.n2) || !unit(r, p.n) {
		return nil, ErrEnc
	}
	gInv := p.gInverse()
	u0 := new(big.Int).Set(ct)
	u1 := new(big.Int).Mod(new(big.Int).Mul(ct, gInv), p.n2)
	u := [2]*big.Int{u0, u1}

	// Ensure witness (ct, r) matches claimed branch before emitting a proof.
	if new(big.Int).Exp(r, p.n, p.n2).Cmp(u[bit]) != 0 {
		return nil, ErrEnc
	}

	sim := 1 - bit
	uSimInv := new(big.Int).ModInverse(u[sim], p.n2)
	if uSimInv == nil {
		return nil, ErrEnc
	}
	ctBytes := ct.Bytes()
	if !isCanonicalPositive(ctBytes) {
		return nil, ErrEnc
	}

	ws := make([]*big.Int, bitORRounds)
	zSims := make([]*big.Int, bitORRounds)
	eSims := make([][sha256.Size]byte, bitORRounds)
	for i := 0; i < bitORRounds; i++ {
		w, err := randomUnit(p.n)
		if err != nil {
			return nil, ErrEnc
		}
		zSim, err := randomUnit(p.n)
		if err != nil {
			return nil, ErrEnc
		}
		if _, err := io.ReadFull(rand.Reader, eSims[i][:]); err != nil {
			return nil, ErrEnc
		}
		ws[i] = w
		zSims[i] = zSim
	}

	a0s := make([][]byte, bitORRounds)
	a1s := make([][]byte, bitORRounds)
	var wg sync.WaitGroup
	wg.Add(bitORRounds)
	for i := 0; i < bitORRounds; i++ {
		go func(idx int) {
			defer wg.Done()
			var a [2]*big.Int
			a[bit] = new(big.Int).Exp(ws[idx], p.n, p.n2)

			eSim := new(big.Int).SetBytes(eSims[idx][:])
			aSim := new(big.Int).Exp(uSimInv, eSim, p.n2)
			aSim.Mul(aSim, new(big.Int).Exp(zSims[idx], p.n, p.n2))
			aSim.Mod(aSim, p.n2)
			a[sim] = aSim

			a0s[idx] = a[0].Bytes()
			a1s[idx] = a[1].Bytes()
		}(i)
	}
	wg.Wait()

	for i := 0; i < bitORRounds; i++ {
		if !isCanonicalPositive(a0s[i]) || !isCanonicalPositive(a1s[i]) {
			return nil, ErrEnc
		}
	}

	challenges := bitORChallenges(p.n, domain, ctBytes, a0s, a1s)

	rounds := make([]bitORRound, bitORRounds)
	for i := 0; i < bitORRounds; i++ {
		var e [2][]byte
		e[sim] = append([]byte(nil), eSims[i][:]...)
		eRealBytes := make([]byte, sha256.Size)
		for j := range eRealBytes {
			eRealBytes[j] = challenges[i][j] ^ eSims[i][j]
		}
		e[bit] = eRealBytes

		eReal := new(big.Int).SetBytes(eRealBytes)
		var z [2]*big.Int
		z[sim] = zSims[i]
		zReal := new(big.Int).Exp(r, eReal, p.n)
		zReal.Mul(zReal, ws[i])
		zReal.Mod(zReal, p.n)
		if !unit(zReal, p.n) {
			return nil, ErrEnc
		}
		z[bit] = zReal

		rounds[i] = bitORRound{
			A0: a0s[i],
			A1: a1s[i],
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
	c := new(big.Int).SetBytes(ct)
	if !unit(c, p.n2) {
		return ErrBitProof
	}
	pf, compressed, err := decodeBitORProof(proof)
	if err != nil {
		return err
	}
	if compressed {
		return p.verifyCompressedBit(c, ct, pf, domain, nLen, n2Len, parallel)
	}

	a0Bytes := make([][]byte, bitORRounds)
	a1Bytes := make([][]byte, bitORRounds)
	a0s := make([]*big.Int, bitORRounds)
	a1s := make([]*big.Int, bitORRounds)
	z0s := make([]*big.Int, bitORRounds)
	z1s := make([]*big.Int, bitORRounds)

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
		a0 := new(big.Int).SetBytes(rd.A0)
		a1 := new(big.Int).SetBytes(rd.A1)
		z0 := new(big.Int).SetBytes(rd.Z0)
		z1 := new(big.Int).SetBytes(rd.Z1)
		if !unit(a0, p.n2) || !unit(a1, p.n2) || !unit(z0, p.n) || !unit(z1, p.n) {
			return ErrBitProof
		}
		a0Bytes[i] = rd.A0
		a1Bytes[i] = rd.A1
		a0s[i] = a0
		a1s[i] = a1
		z0s[i] = z0
		z1s[i] = z1
	}

	expected := bitORChallenges(p.n, domain, ct, a0Bytes, a1Bytes)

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
	u1 := new(big.Int).Mod(new(big.Int).Mul(c, gInv), p.n2)

	if !parallel {
		for i := 0; i < bitORRounds; i++ {
			rd := pf.Rounds[i]
			if !verifyORBranch(p.n, p.n2, u0, a0s[i], new(big.Int).SetBytes(rd.E0), z0s[i]) {
				return ErrBitProof
			}
			if !verifyORBranch(p.n, p.n2, u1, a1s[i], new(big.Int).SetBytes(rd.E1), z1s[i]) {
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
			rd := pf.Rounds[idx]
			if !verifyORBranch(p.n, p.n2, u0, a0s[idx], new(big.Int).SetBytes(rd.E0), z0s[idx]) {
				return
			}
			if !verifyORBranch(p.n, p.n2, u1, a1s[idx], new(big.Int).SetBytes(rd.E1), z1s[idx]) {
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
	z0s := make([]*big.Int, bitORRounds)
	z1s := make([]*big.Int, bitORRounds)
	e0s := make([]*big.Int, bitORRounds)
	e1s := make([]*big.Int, bitORRounds)

	for i, rd := range pf.Rounds {
		if !isCanonicalPositive(rd.Z0) || len(rd.Z0) > nLen ||
			!isCanonicalPositive(rd.Z1) || len(rd.Z1) > nLen {
			return ErrBitProof
		}
		if len(rd.E0) != sha256.Size || len(rd.E1) != sha256.Size {
			return ErrBitProof
		}
		z0 := new(big.Int).SetBytes(rd.Z0)
		z1 := new(big.Int).SetBytes(rd.Z1)
		if !unit(z0, p.n) || !unit(z1, p.n) {
			return ErrBitProof
		}
		z0s[i] = z0
		z1s[i] = z1
		e0s[i] = new(big.Int).SetBytes(rd.E0)
		e1s[i] = new(big.Int).SetBytes(rd.E1)
	}

	gInv := p.gInverse()
	u0 := c
	u1 := new(big.Int).Mod(new(big.Int).Mul(c, gInv), p.n2)
	if u0.Sign() <= 0 || u1.Sign() <= 0 {
		return ErrBitProof
	}
	// Montgomery simultaneous inversion: compute (u0 * u1)^-1 mod N^2 once
	// instead of two independent 6144-bit ModInverse calls. Since Z/N^2Z is
	// commutative, gcd(u0*u1 mod N^2, N^2) == 1 iff both u0 and u1 are units.
	prod := new(big.Int).Mul(u0, u1)
	prod.Mod(prod, p.n2)
	if prod.Sign() <= 0 {
		return ErrBitProof
	}
	inv := new(big.Int).ModInverse(prod, p.n2)
	if inv == nil {
		return ErrBitProof
	}
	u0Inv := new(big.Int).Mul(inv, u1)
	u0Inv.Mod(u0Inv, p.n2)
	u1Inv := new(big.Int).Mul(inv, u0)
	u1Inv.Mod(u1Inv, p.n2)

	a0Bytes := make([][]byte, bitORRounds)
	a1Bytes := make([][]byte, bitORRounds)

	if !parallel {
		for i := 0; i < bitORRounds; i++ {
			a0b, ok0 := reconstructORCommitment(p.n, p.n2, n2Len, u0Inv, e0s[i], z0s[i])
			if !ok0 {
				return ErrBitProof
			}
			a1b, ok1 := reconstructORCommitment(p.n, p.n2, n2Len, u1Inv, e1s[i], z1s[i])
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
				a0b, ok0 := reconstructORCommitment(p.n, p.n2, n2Len, u0Inv, e0s[idx], z0s[idx])
				if !ok0 {
					return
				}
				a1b, ok1 := reconstructORCommitment(p.n, p.n2, n2Len, u1Inv, e1s[idx], z1s[idx])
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

	expected := bitORChallenges(p.n, domain, ct, a0Bytes, a1Bytes)

	var xor [sha256.Size]byte
	for i, rd := range pf.Rounds {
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
	zn := new(big.Int).Exp(z, n, n2)
	ue := new(big.Int).Exp(uInv, e, n2)
	a := new(big.Int).Mul(zn, ue)
	a.Mod(a, n2)
	if !unit(a, n2) {
		return nil, false
	}
	ab := a.Bytes()
	if !isCanonicalPositive(ab) || len(ab) > n2Len {
		return nil, false
	}
	return ab, true
}

func verifyORBranch(n, n2, u, a, e, z *big.Int) bool {
	lhs := new(big.Int).Exp(z, n, n2)
	rhs := new(big.Int).Exp(u, e, n2)
	rhs.Mul(rhs, a)
	rhs.Mod(rhs, n2)
	return lhs.Cmp(rhs) == 0
}

// DecryptAndProve decrypts a ciphertext with the private key and returns its
// plaintext together with a GMR-backed ProveEqual transcript for that aggregate
// ciphertext without needing the caller to supply the encryption randomness.
func (p *Paillier) DecryptAndProve(ct []byte) (*big.Int, []byte, error) {
	if !p.validPublic() || p.lambda == nil || p.mu == nil {
		return nil, nil, ErrDec
	}
	m, err := p.Decrypt(ct)
	if err != nil {
		return nil, nil, err
	}
	c := new(big.Int).SetBytes(ct)
	gminv := p.powGInv(m)
	u := new(big.Int).Mul(c, gminv)
	u.Mod(u, p.n2)
	rBase := new(big.Int).Mod(u, p.n)
	dN := new(big.Int).ModInverse(p.n, p.lambda)
	if dN == nil {
		return nil, nil, ErrDec
	}
	r := new(big.Int).Exp(rBase, dN, p.n)
	if !unit(r, p.n) {
		return nil, nil, ErrDec
	}
	check, err := p.EncryptWithR(m, r)
	if err != nil || !bytes.Equal(check, ct) {
		return nil, nil, ErrDec
	}
	proof, err := p.ProveEqual(ct, m, r)
	if err != nil {
		return nil, nil, err
	}
	return m, proof, nil
}
