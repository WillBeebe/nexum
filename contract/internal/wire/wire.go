// Package wire implements only the fixed-schema JSON and Nexum packet profile.
package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	PacketLimit = 96 << 10
	BodyLimit   = 65536
)

var (
	Identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	Digest     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	SessionID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	EnvName    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

func Fail(code, field string) error {
	return &contract.Failure{Code: code, Field: field, Detail: "contract check failed"}
}

func FailDetail(code, field, detail string) error {
	return &contract.Failure{Code: code, Field: field, Detail: detail}
}

func Hash(b []byte) string         { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func Encode(v any) ([]byte, error) { return json.Marshal(v) }

func Number(s string) (uint64, bool) {
	u, e := strconv.ParseUint(s, 10, 64)
	return u, e == nil && strconv.FormatUint(u, 10) == s
}

func Time(s string) (time.Time, bool) {
	v, e := time.Parse(time.RFC3339Nano, s)
	return v, e == nil && !v.IsZero() && v.UTC().Format(time.RFC3339Nano) == s
}

// Decode accepts only fixed typed structs (no maps, interfaces or raw JSON).
// The round trip also rejects duplicates, omitted required fields, explicit
// nulls, unknown fields, unpaired surrogates, trailing data and aliases.
func Decode(b []byte, limit int, out any) error {
	if len(b) > limit {
		return Fail(contract.CodeLimit, "bytes")
	}
	if !utf8.Valid(b) {
		return Fail(contract.CodeMalformed, "utf8")
	}
	depth := 0
	quoted, escaped := false, false
	for _, c := range b {
		if quoted {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '[', '{':
			depth++
			if depth > 32 {
				return Fail(contract.CodeLimit, "depth")
			}
		case ']', '}':
			depth--
		}
	}
	if json.Unmarshal(b, out) != nil {
		return Fail(contract.CodeMalformed, "json")
	}
	canonical, err := Encode(out)
	if err != nil || !bytes.Equal(canonical, b) {
		return Fail(contract.CodeMalformed, "canonical")
	}
	return nil
}

// Packet validates a single-packet Nexum envelope against pub, kind, and stream prefix.
func Packet(p nex.SignedPacket, pub nex.Public, kind nex.PacketKind, prefix string) (time.Time, error) {
	t, ok := Time(p.CreatedAtUTC)
	sid := prefix + Hash(p.PayloadBytes)
	gen, err := nex.PacketGenesisHash(sid, kind, pub.ID())
	b, encErr := Encode(p)
	if encErr != nil || len(b) > PacketLimit || len(p.PayloadBytes) > BodyLimit {
		return time.Time{}, Fail(contract.CodeLimit, prefix)
	}
	if !ok || err != nil || p.Version != nex.PacketVersionV1 || p.Kind != kind || p.StreamID != sid || p.Seq != 0 || p.TotalPackets != 1 || p.PrevPacketHash != gen || pub.Validate() != nil || nex.VerifyPacket(pub, p) != nil {
		return time.Time{}, Fail(contract.CodeBadPacket, prefix)
	}
	return t, nil
}

// CheckSigned verifies a packet returned by a Signer matches the expected
// public key, timestamp, kind, stream prefix, and exact payload bytes.
func CheckSigned(p nex.SignedPacket, pub nex.Public, kind nex.PacketKind, prefix string, wantAt time.Time, wantBody []byte) error {
	seen, err := Packet(p, pub, kind, prefix)
	if err != nil {
		return err
	}
	if !seen.Equal(wantAt) || !bytes.Equal(p.PayloadBytes, wantBody) {
		return Fail(contract.CodeBadPacket, prefix)
	}
	return nil
}

// PreparePacket builds an unsigned single-packet Nexum request for signing.
func PreparePacket(pub nex.Public, kind nex.PacketKind, prefix string, at time.Time, body []byte) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	if len(body) > BodyLimit {
		return zero, Fail(contract.CodeLimit, prefix)
	}
	if pub.Validate() != nil || at.IsZero() {
		return zero, Fail(contract.CodeBadPacket, prefix)
	}
	sid := prefix + Hash(body)
	gen, err := nex.PacketGenesisHash(sid, kind, pub.ID())
	if err != nil {
		return zero, Fail(contract.CodeBadPacket, prefix)
	}
	return nex.SignedPacket{
		Version:        nex.PacketVersionV1,
		StreamID:       sid,
		Kind:           kind,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: gen,
		AuthorID:       pub.ID(),
		CreatedAtUTC:   at.UTC().Format(time.RFC3339Nano),
		PayloadBytes:   bytes.Clone(body),
	}, nil
}
