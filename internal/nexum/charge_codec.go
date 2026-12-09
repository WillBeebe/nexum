package nexum

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/WillBeebe/nexum/v2/quarry/keccak"
)

// ChargeDigest uses domain-separated legacy Keccak-256, matching the local
// quarry. Both the domain and payload are length prefixed.
func ChargeDigest(domain string, data []byte) ChargeHash {
	var b bytes.Buffer
	putChargeBytes(&b, []byte(domain))
	putChargeBytes(&b, data)
	h := keccak.NewLegacyKeccak256()
	h.Write(b.Bytes())
	var out ChargeHash
	copy(out[:], h.Sum(nil))
	return out
}
func putChargeBytes(b *bytes.Buffer, v []byte) {
	binary.Write(b, binary.BigEndian, uint32(len(v)))
	b.Write(v)
}
func (t ChargeTerms) Canonical() []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, t.Version)
	b.Write(t.NetworkID[:])
	putChargeBytes(&b, []byte(t.Requester))
	putChargeBytes(&b, []byte(t.Worker))
	b.Write(t.RequesterNonce[:])
	b.Write(t.ResourceID[:])
	b.WriteByte(byte(t.Mode))
	b.WriteByte(byte(t.Policy))
	binary.Write(&b, binary.BigEndian, t.MaxAmount)
	binary.Write(&b, binary.BigEndian, t.ExpiresAtHeight)
	b.Write(t.WorkTermsHash[:])
	return b.Bytes()
}
func (c ChargeCommand) Unsigned() []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, c.Version)
	b.Write(c.NetworkID[:])
	b.Write(c.ChargeID[:])
	b.Write(c.RequestID[:])
	binary.Write(&b, binary.BigEndian, c.ExpectedRevision)
	b.WriteByte(byte(c.Action))
	if c.Terms == nil {
		b.WriteByte(0)
	} else {
		b.WriteByte(1)
		putChargeBytes(&b, c.Terms.Canonical())
	}
	binary.Write(&b, binary.BigEndian, c.Amount)
	b.Write(c.Evidence[:])
	return b.Bytes()
}
func (c ChargeCommand) MarshalBinary() ([]byte, error) {
	if err := c.ValidateShape(); err != nil {
		return nil, err
	}
	if len(c.Signature) != 64 || (len(c.Approval) != 0 && len(c.Approval) != 64) {
		return nil, ErrChargeSignature
	}
	var b bytes.Buffer
	putChargeBytes(&b, c.Unsigned())
	putChargeBytes(&b, c.Signature)
	putChargeBytes(&b, c.Approval)
	if b.Len() > MaxChargeCommandBytes {
		return nil, ErrChargeEncoding
	}
	return b.Bytes(), nil
}

type chargeReader struct {
	*bytes.Reader
	err error
}

func newChargeReader(b []byte) *chargeReader { return &chargeReader{Reader: bytes.NewReader(b)} }
func (r *chargeReader) read(v any) {
	if r.err == nil {
		r.err = binary.Read(r.Reader, binary.BigEndian, v)
	}
}
func (r *chargeReader) blob(max uint32) []byte {
	var n uint32
	r.read(&n)
	if r.err != nil {
		return nil
	}
	if n > max || uint64(n) > uint64(r.Len()) {
		r.err = ErrChargeEncoding
		return nil
	}
	b := make([]byte, n)
	_, r.err = io.ReadFull(r.Reader, b)
	return b
}
func (r *chargeReader) done() bool { return r.err == nil && r.Len() == 0 }
func decodeChargeTerms(b []byte) (ChargeTerms, error) {
	var t ChargeTerms
	r := newChargeReader(b)
	r.read(&t.Version)
	r.read(&t.NetworkID)
	t.Requester = Party(r.blob(64))
	t.Worker = Party(r.blob(64))
	r.read(&t.RequesterNonce)
	r.read(&t.ResourceID)
	r.read(&t.Mode)
	r.read(&t.Policy)
	r.read(&t.MaxAmount)
	r.read(&t.ExpiresAtHeight)
	r.read(&t.WorkTermsHash)
	if !r.done() {
		return t, ErrChargeEncoding
	}
	return t, t.Validate()
}
func DecodeChargeCommand(b []byte) (ChargeCommand, error) {
	var c ChargeCommand
	if len(b) > MaxChargeCommandBytes {
		return c, ErrChargeEncoding
	}
	outer := newChargeReader(b)
	unsigned := outer.blob(MaxChargeCommandBytes)
	c.Signature = outer.blob(64)
	c.Approval = outer.blob(64)
	if !outer.done() {
		return c, ErrChargeEncoding
	}
	r := newChargeReader(unsigned)
	r.read(&c.Version)
	r.read(&c.NetworkID)
	r.read(&c.ChargeID)
	r.read(&c.RequestID)
	r.read(&c.ExpectedRevision)
	r.read(&c.Action)
	var present byte
	r.read(&present)
	if present == 1 {
		t, err := decodeChargeTerms(r.blob(512))
		if err != nil {
			return c, err
		}
		c.Terms = &t
	} else if present != 0 {
		return c, ErrChargeEncoding
	}
	r.read(&c.Amount)
	r.read(&c.Evidence)
	if !r.done() {
		return c, ErrChargeEncoding
	}
	encoded, err := c.MarshalBinary()
	if err != nil {
		return c, err
	}
	if !bytes.Equal(encoded, b) {
		return c, ErrChargeEncoding
	}
	return c, nil
}
