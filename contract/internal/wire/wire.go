// Package wire implements only the fixed-schema JSON and Nexum packet profile.
package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/contractw5"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	PacketLimit = 96 << 10
	BodyLimit   = 65536
)

type Pattern struct{ fn func(string) bool }

func (p Pattern) MatchString(s string) bool { return p.fn(s) }

func boundedStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return ""
}

var (
	Identifier = Pattern{fn: func(s string) bool {
		ok, err := contractw5.TryValidIdentifier(int64(len(s)), boundedStr(s, 256))
		return err == nil && ok
	}}
	Digest = Pattern{fn: func(s string) bool {
		ok, err := contractw5.TryValidDigest(int64(len(s)), boundedStr(s, 128))
		return err == nil && ok
	}}
	SessionID = Pattern{fn: func(s string) bool {
		ok, err := contractw5.TryValidSessionId(int64(len(s)), boundedStr(s, 64))
		return err == nil && ok
	}}
	EnvName = Pattern{fn: func(s string) bool {
		ok, err := contractw5.TryValidEnvName(int64(len(s)), boundedStr(s, 128))
		return err == nil && ok
	}}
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
	res, err := contractw5.TryParseCanonicalUint64(int64(len(s)), boundedStr(s, 64))
	if err != nil || !res.Ok {
		return 0, false
	}
	return res.Val, true
}

func Time(s string) (time.Time, bool) {
	res, err := contractw5.TryParseCanonicalUtcTime(int64(len(s)), boundedStr(s, 64))
	if err != nil || !res.Ok {
		return time.Time{}, false
	}
	return time.Unix(res.UnixSec, res.Nsec).UTC(), true
}

func mapWireDecision(dec contractw5.WireDecision, ferr error, fallbackCode, fallbackField string) error {
	if ferr != nil {
		return Fail(fallbackCode, fallbackField)
	}
	if dec.Ok {
		return nil
	}
	return Fail(dec.Code, dec.Field)
}

// Decode accepts only fixed typed structs (no maps, interfaces or raw JSON).
// The round trip also rejects duplicates, omitted required fields, explicit
// nulls, unknown fields, unpaired surrogates, trailing data and aliases.
func Decode(b []byte, limit int, out any) error {
	pre, err := contractw5.TryCheckDecodeBounds(int64(len(b)), int64(limit), utf8.Valid(b))
	if derr := mapWireDecision(pre, err, contract.CodeMalformed, "decode"); derr != nil {
		return derr
	}
	st := contractw5.JsonDepthState{Ok: true}
	for off := 0; off < len(b); off += 65536 {
		end := min(off+65536, len(b))
		st, err = contractw5.TryScanJsonDepthChunk(st, b[off:end])
		if err != nil {
			return Fail(contract.CodeLimit, "depth")
		}
		if !st.Ok {
			return Fail(st.ErrCode, st.ErrField)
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
	t, timeOK := Time(p.CreatedAtUTC)
	sid := prefix + Hash(p.PayloadBytes)
	gen, err := nex.PacketGenesisHash(sid, kind, pub.ID())
	b, encErr := Encode(p)
	dec, werr := contractw5.TryValidatePacketMeta(contractw5.PacketMetaSpec{
		TimeOk:       timeOK,
		EncOk:        encErr == nil,
		EncLen:       int64(len(b)),
		PayloadLen:   int64(len(p.PayloadBytes)),
		GenErr:       err != nil,
		Version:      int64(p.Version),
		WantVersion:  int64(nex.PacketVersionV1),
		KindEq:       p.Kind == kind,
		StreamIdEq:   p.StreamID == sid,
		Seq:          p.Seq,
		TotalPackets: p.TotalPackets,
		PrevHashEq:   p.PrevPacketHash == gen,
		PubOk:        pub.Validate() == nil,
		SigOk:        nex.VerifyPacket(pub, p) == nil,
		Prefix:       boundedStr(prefix, 64),
	})
	if derr := mapWireDecision(dec, werr, contract.CodeBadPacket, boundedStr(prefix, 64)); derr != nil {
		return time.Time{}, derr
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
	dec, werr := contractw5.TryValidateCheckSigned(true, seen.Equal(wantAt), bytes.Equal(p.PayloadBytes, wantBody), boundedStr(prefix, 64))
	return mapWireDecision(dec, werr, contract.CodeBadPacket, boundedStr(prefix, 64))
}

// PreparePacket builds an unsigned single-packet Nexum request for signing.
func PreparePacket(pub nex.Public, kind nex.PacketKind, prefix string, at time.Time, body []byte) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	dec, werr := contractw5.TryValidatePreparePacket(int64(len(body)), pub.Validate() == nil, at.IsZero(), boundedStr(prefix, 64))
	if derr := mapWireDecision(dec, werr, contract.CodeBadPacket, boundedStr(prefix, 64)); derr != nil {
		return zero, derr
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
