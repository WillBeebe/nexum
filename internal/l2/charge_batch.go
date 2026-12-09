package l2

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/WillBeebe/nexum/v2/internal/nexum"
	"github.com/WillBeebe/nexum/v2/internal/pow"
)

// ChargeHeader is a new protocol commitment; legacy escrow roots are unchanged.
// The PoW header binds its full digest. TimeUnix is zero (height is the clock).
type ChargeHeader struct {
	Version                                             uint32
	NetworkID                                           nexum.ChargeHash
	Height                                              uint64
	Parent, PriorState, Operations, Receipts, NextState nexum.ChargeHash
}

func (h ChargeHeader) Digest() nexum.ChargeHash {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, h.Version)
	b.Write(h.NetworkID[:])
	binary.Write(&b, binary.BigEndian, h.Height)
	for _, v := range []nexum.ChargeHash{h.Parent, h.PriorState, h.Operations, h.Receipts, h.NextState} {
		b.Write(v[:])
	}
	return nexum.ChargeDigest("nexum/charge/header/v1", b.Bytes())
}
func SealCharge(h ChargeHeader, bits int) (pow.Header, error) {
	if h.Version != nexum.ChargeVersion || h.Height == 0 || bits < 0 || bits > 16 {
		return pow.Header{}, fmt.Errorf("charge: invalid seal parameters")
	}
	p, _, err := pow.Search(pow.Header{Parent: h.Parent, BatchRoot: h.Digest(), DiffBits: bits}, 1)
	return p, err
}
func VerifyChargeSeal(h ChargeHeader, p pow.Header, bits int) error {
	if h.Version != nexum.ChargeVersion || h.Height == 0 || bits < 0 || bits > 16 || p.DiffBits != bits || p.TimeUnix != 0 || p.Parent != h.Parent || p.BatchRoot != h.Digest() || !p.Valid() {
		return fmt.Errorf("charge: invalid batch seal")
	}
	return nil
}
