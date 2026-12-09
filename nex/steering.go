package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// SteerSignatureDomain separates steering signatures from every other signed
// nex object.
const SteerSignatureDomain = "nex-steer-directive/v1"

const effectiveContextDomain = "nex-effective-context/v1"

// Steering directive operations.
const (
	SteerAppend  = "append"
	SteerReplace = "replace"
	SteerRevoke  = "revoke"
)

const (
	minSteerLayer          = 1
	maxSteerLayer          = 5
	maxSteerSelectorValues = 1024
)

var (
	// ErrConstitutionalLock rejects any attempt to steer Layer 0.
	ErrConstitutionalLock = errors.New("nex: layer 0 is constitutional and cannot be steered")
	ErrSteerUnauthorized  = errors.New("nex: steer directive issuer, signature or scope not authorized")
	ErrSteerExpired       = errors.New("nex: steer directive expired")
	ErrSteerPayload       = errors.New("nex: steer payload does not match its committed digest")
	ErrSteerDirective     = errors.New("nex: malformed steer directive")
)

// SteerSelector chooses which agents a directive applies to. An empty
// dimension is a wildcard. Every non-empty dimension must match (AND across
// dimensions); any value within a dimension matches (OR within a dimension).
// MinFailStreak of 0 is a wildcard.
type SteerSelector struct {
	Roles, MicroRoles, Subsystems, ModelFamilies, Tags, AgentIDs []string
	Shards                                                       []int
	MinFailStreak                                                int
}

// AgentProfile is the endpoint's view of one agent when selecting directives.
type AgentProfile struct {
	AgentID, Role, MicroRole, Subsystem, ModelFamily string
	Shard                                            int
	Tags                                             []string
	FailStreak                                       int
}

// Matches reports whether p falls inside the selector.
func (s SteerSelector) Matches(p AgentProfile) bool {
	in := func(set []string, v string) bool { return len(set) == 0 || slices.Contains(set, v) }
	if !in(s.Roles, p.Role) || !in(s.MicroRoles, p.MicroRole) || !in(s.Subsystems, p.Subsystem) ||
		!in(s.ModelFamilies, p.ModelFamily) || !in(s.AgentIDs, p.AgentID) {
		return false
	}
	if len(s.Shards) > 0 && !slices.Contains(s.Shards, p.Shard) {
		return false
	}
	if len(s.Tags) > 0 && !slices.ContainsFunc(p.Tags, func(t string) bool { return slices.Contains(s.Tags, t) }) {
		return false
	}
	return s.MinFailStreak == 0 || p.FailStreak >= s.MinFailStreak
}

func (s SteerSelector) valid() bool {
	for _, dim := range [][]string{s.Roles, s.MicroRoles, s.Subsystems, s.ModelFamilies, s.Tags, s.AgentIDs} {
		if !uniqueStrings(dim, maxSteerSelectorValues, coordinationText) {
			return false
		}
	}
	if len(s.Shards) > maxSteerSelectorValues || s.MinFailStreak < 0 {
		return false
	}
	seen := make(map[int]bool, len(s.Shards))
	for _, shard := range s.Shards {
		if shard < 0 || seen[shard] {
			return false
		}
		seen[shard] = true
	}
	return true
}

// SteerDirective injects a content-addressed payload into layers 1..5 of the
// selected agents' context. Payloads travel by PayloadSHA256 reference only;
// a revoke may omit it. Issuer is the signing key's Public.ID().
type SteerDirective struct {
	DirectiveID            string
	Epoch                  uint64
	Layer                  int
	Op                     string
	Selector               SteerSelector
	Priority               int
	PayloadSHA256          string
	TTLTurns               int
	ExpiresHeight          uint64
	Reason                 string
	RatificationProtocolID string
	Issuer                 string
}

type SignedSteerDirective struct {
	Directive SteerDirective
	Signature []byte
}

// SteerAuthority pins a steering key. A non-empty AllowedShards scopes the key
// (for example a shard captain) to directives that explicitly target only
// those shards. MaxLayer is the highest layer the key may steer; 0 permits
// nothing.
type SteerAuthority struct {
	Key           Public
	AllowedShards []int
	MaxLayer      int
}

func (d SteerDirective) validate() error {
	if d.Layer == 0 {
		return ErrConstitutionalLock
	}
	if d.Layer < minSteerLayer || d.Layer > maxSteerLayer || !coordinationName(d.DirectiveID) ||
		d.TTLTurns < 0 || !d.Selector.valid() || !protocolHash(d.Issuer) ||
		(d.Reason != "" && !coordinationText(d.Reason)) ||
		(d.RatificationProtocolID != "" && !protocolHash(d.RatificationProtocolID)) {
		return ErrSteerDirective
	}
	switch d.Op {
	case SteerAppend, SteerReplace:
		if !protocolHash(d.PayloadSHA256) {
			return ErrSteerDirective
		}
	case SteerRevoke:
		if d.PayloadSHA256 != "" && !protocolHash(d.PayloadSHA256) {
			return ErrSteerDirective
		}
	default:
		return ErrSteerDirective
	}
	return nil
}

// SignSteerDirective validates d and signs it with id. An empty Issuer is
// filled with id's public ID; a different Issuer is rejected.
func SignSteerDirective(id Identity, d SteerDirective) (SignedSteerDirective, error) {
	public, err := id.Public()
	if err != nil {
		return SignedSteerDirective{}, err
	}
	if d.Issuer == "" {
		d.Issuer = public.ID()
	} else if d.Issuer != public.ID() {
		return SignedSteerDirective{}, ErrSteerUnauthorized
	}
	if err := d.validate(); err != nil {
		return SignedSteerDirective{}, err
	}
	d.Selector = cloneSteerSelector(d.Selector)
	return SignedSteerDirective{Directive: d, Signature: Sign(id, SteerSignatureDomain, d)}, nil
}

func cloneSteerSelector(s SteerSelector) SteerSelector {
	s.Roles = slices.Clone(s.Roles)
	s.MicroRoles = slices.Clone(s.MicroRoles)
	s.Subsystems = slices.Clone(s.Subsystems)
	s.ModelFamilies = slices.Clone(s.ModelFamilies)
	s.Tags = slices.Clone(s.Tags)
	s.AgentIDs = slices.Clone(s.AgentIDs)
	s.Shards = slices.Clone(s.Shards)
	return s
}

// VerifySteerDirective admits a directive only if it is well formed, signed by
// a pinned authority whose layer and shard scope cover it, unexpired at
// currentHeight, and, when payload is non-nil, bound to that exact payload.
func VerifySteerDirective(sd SignedSteerDirective, authorities []SteerAuthority, currentHeight uint64, payload []byte) error {
	d := sd.Directive
	if err := d.validate(); err != nil {
		return err
	}
	var signed, permitted bool
	for _, a := range authorities {
		if a.Key.Validate() != nil || a.Key.ID() != d.Issuer {
			continue
		}
		if !signed {
			if Verify(a.Key, SteerSignatureDomain, d, sd.Signature) != nil {
				return ErrSteerUnauthorized
			}
			signed = true
		}
		if a.covers(d) {
			permitted = true
			break
		}
	}
	if !permitted {
		return ErrSteerUnauthorized
	}
	if d.ExpiresHeight != 0 && currentHeight > d.ExpiresHeight {
		return ErrSteerExpired
	}
	if payload != nil {
		sum := sha256.Sum256(payload)
		if hex.EncodeToString(sum[:]) != d.PayloadSHA256 {
			return ErrSteerPayload
		}
	}
	return nil
}

func (a SteerAuthority) covers(d SteerDirective) bool {
	if d.Layer > a.MaxLayer {
		return false
	}
	if len(a.AllowedShards) == 0 {
		return true
	}
	if len(d.Selector.Shards) == 0 {
		return false
	}
	for _, shard := range d.Selector.Shards {
		if !slices.Contains(a.AllowedShards, shard) {
			return false
		}
	}
	return true
}

// ContextLayer is one admitted entry of an agent's effective context stack.
type ContextLayer struct {
	Layer         int
	DirectiveID   string
	PayloadSHA256 string
	Priority      int
}

// ComposeContextStack derives one agent's layered context from already
// verified directives. Malformed directives, including any Layer 0 attempt,
// and directives whose selector does not match p are ignored. Then:
//
//   - for each DirectiveID only the highest Epoch append/replace survives;
//   - a matching revoke removes that DirectiveID at its Epoch or earlier;
//   - per layer, the highest-Priority replace (ties: lowest DirectiveID) wins,
//     dropping other replaces and lower-Priority entries of that layer.
//
// Entries are ordered by Layer asc, Priority desc, DirectiveID asc. The result
// and effectiveContextHash are independent of input order.
func ComposeContextStack(l0SHA256 string, directives []SteerDirective, p AgentProfile) ([]ContextLayer, string) {
	current := map[string]SteerDirective{}
	revoked := map[string]uint64{}
	for _, d := range directives {
		if d.validate() != nil || !d.Selector.Matches(p) {
			continue
		}
		if d.Op == SteerRevoke {
			if e, ok := revoked[d.DirectiveID]; !ok || d.Epoch > e {
				revoked[d.DirectiveID] = d.Epoch
			}
			continue
		}
		if old, ok := current[d.DirectiveID]; !ok || newerDirective(d, old) {
			current[d.DirectiveID] = d
		}
	}
	var kept []SteerDirective
	for id, d := range current {
		if e, ok := revoked[id]; ok && d.Epoch <= e {
			continue
		}
		kept = append(kept, d)
	}
	slices.SortFunc(kept, func(a, b SteerDirective) int {
		if a.Layer != b.Layer {
			return a.Layer - b.Layer
		}
		if a.Priority != b.Priority {
			if a.Priority > b.Priority {
				return -1
			}
			return 1
		}
		return strings.Compare(a.DirectiveID, b.DirectiveID)
	})

	// After sorting, the first replace in each layer is its winner.
	winner := map[int]SteerDirective{}
	for _, d := range kept {
		if _, ok := winner[d.Layer]; !ok && d.Op == SteerReplace {
			winner[d.Layer] = d
		}
	}
	layers := make([]ContextLayer, 0, len(kept))
	for _, d := range kept {
		if w, ok := winner[d.Layer]; ok {
			if (d.Op == SteerReplace && d.DirectiveID != w.DirectiveID) || d.Priority < w.Priority {
				continue
			}
		}
		layers = append(layers, ContextLayer{Layer: d.Layer, DirectiveID: d.DirectiveID,
			PayloadSHA256: d.PayloadSHA256, Priority: d.Priority})
	}
	return layers, Hash(struct {
		Domain string
		L0     string
		Layers []ContextLayer
	}{effectiveContextDomain, l0SHA256, layers})
}

// newerDirective orders two directives sharing a DirectiveID: higher Epoch
// first, then a content-hash tie-break so the choice never depends on input
// order.
func newerDirective(a, b SteerDirective) bool {
	if a.Epoch != b.Epoch {
		return a.Epoch > b.Epoch
	}
	return Hash(a) < Hash(b)
}
