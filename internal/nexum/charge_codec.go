package nexum

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// ChargeDigest computes the domain-separated SHA-256 digest used by
// chargeledger. Both the domain and payload are uint32 length-prefixed.
func ChargeDigest(domain string, payload []byte) ChargeHash {
	var b bytes.Buffer
	putChargeBytes(&b, []byte(domain))
	putChargeBytes(&b, payload)
	return ChargeHash(sha256.Sum256(b.Bytes()))
}

func putChargeBytes(b *bytes.Buffer, v []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(v)))
	b.Write(hdr[:])
	b.Write(v)
}
