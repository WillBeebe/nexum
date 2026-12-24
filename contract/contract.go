// Package contract defines the shared types and signer capability for
// Nexum v3 trust, detached signed evidence, and execution contracts.
package contract

import (
	"bytes"
	"context"

	"github.com/WillBeebe/nexum/v3/contract/internal/contractw5"
	"github.com/WillBeebe/nexum/v3/nex"
)

// Stable Failure.Code values defined by the Phase 2 contract profile.
const (
	CodeLimit              = "limit"
	CodeMalformed          = "malformed"
	CodeUnsupportedSchema  = "unsupported_schema"
	CodeUntrusted          = "untrusted"
	CodeRollback           = "rollback"
	CodeFork               = "fork"
	CodeStaleHead          = "stale_head"
	CodeRevoked            = "revoked"
	CodeInactiveKey        = "inactive_key"
	CodeBadPacket          = "bad_packet"
	CodeWrongContext       = "wrong_context"
	CodeExpired            = "expired"
	CodeDigestMismatch     = "digest_mismatch"
	CodeConflict           = "conflict"
	CodeMissingTime        = "missing_time"
	CodeBadTime            = "bad_time"
	CodeOutsideWindow      = "outside_window"
	CodeStaleLease         = "stale_lease"
	CodeStaleFence         = "stale_fence"
	CodeOutsideGrant       = "outside_grant"
	CodeUnsupportedControl = "unsupported_control"
	CodeMissingProof       = "missing_proof"
	CodeControlMismatch    = "control_mismatch"
	CodeIncomplete         = "incomplete"
)

// Signer represents one purpose-restricted local or remote key. The caller
// checks the returned packet against its original request and expected key.
type Signer interface {
	Public() (nex.Public, error)
	SignPacket(context.Context, nex.SignedPacket) (nex.SignedPacket, error)
}

// LocalSigner wraps a local nex.Identity as a Signer without exposing private
// key material to callers.
type LocalSigner struct {
	id  nex.Identity
	pub nex.Public
}

// NewLocalSigner validates id and returns a LocalSigner backed by a private
// copy of its key bytes.
func NewLocalSigner(id nex.Identity) (*LocalSigner, error) {
	pub, err := id.Public()
	pubValid := err == nil && pub.Validate() == nil
	dec, werr := contractw5.TryValidateLocalSignerNew(err == nil, pubValid)
	if werr != nil || !dec.Ok {
		detail := "invalid local identity"
		if err == nil && !pubValid {
			detail = "invalid signer public key"
		}
		return nil, &Failure{Code: CodeUntrusted, Field: "signer", Detail: detail}
	}
	return &LocalSigner{
		id: nex.Identity{
			Signing:    bytes.Clone(id.Signing),
			Encryption: bytes.Clone(id.Encryption),
		},
		pub: nex.Public{
			Signing:    bytes.Clone(pub.Signing),
			Encryption: bytes.Clone(pub.Encryption),
		},
	}, nil
}

// Public returns a cloned copy of the signer's Nexum public key.
func (s *LocalSigner) Public() (nex.Public, error) {
	if s == nil {
		return nex.Public{}, &Failure{Code: CodeUntrusted, Field: "signer", Detail: "nil signer"}
	}
	return nex.Public{
		Signing:    bytes.Clone(s.pub.Signing),
		Encryption: bytes.Clone(s.pub.Encryption),
	}, nil
}

// SignPacket signs req after checking context cancellation and author binding.
func (s *LocalSigner) SignPacket(ctx context.Context, req nex.SignedPacket) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	if s != nil && ctx != nil {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
	}
	authorMatch := s != nil && req.AuthorID == s.pub.ID()
	dec, werr := contractw5.TryValidateLocalSignerSign(s != nil, req.AuthorID == "", authorMatch)
	if werr != nil || !dec.Ok {
		if dec.Code == CodeBadPacket {
			return zero, &Failure{Code: CodeBadPacket, Field: "author_id", Detail: "signer identity mismatch"}
		}
		return zero, &Failure{Code: CodeUntrusted, Field: "signer", Detail: "nil signer"}
	}
	return nex.SignPacket(s.id, req)
}

// Ref commits to exact detached bytes. Size is a canonical decimal uint64.
type Ref struct {
	SHA256    string `json:"sha256"`
	Size      string `json:"size"`
	MediaType string `json:"media_type"`
}

// Attempt is an exact projection, not another lease or clock.
type Attempt struct {
	Goal             string `json:"goal"`
	Protocol         string `json:"protocol"`
	Task             string `json:"task"`
	Worker           string `json:"worker"`
	Request          string `json:"request"`
	Generation       string `json:"generation"`
	LeaseUntilHeight string `json:"lease_until_height"`
}

// Failure allows callers to branch on Code, never Detail.
type Failure struct{ Code, Field, Detail string }

func (f *Failure) Error() string { return f.Code + ": " + f.Field + ": " + f.Detail }
