package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex/internal/protov3"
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

func toSteerInt64s(xs []int) []int64 {
	out := make([]int64, len(xs))
	for i, x := range xs {
		out[i] = int64(x)
	}
	return out
}

func toProtoSteerSelector(s SteerSelector) protov3.SteerSelectorSpec {
	return protov3.SteerSelectorSpec{
		Roles:         s.Roles,
		MicroRoles:    s.MicroRoles,
		Subsystems:    s.Subsystems,
		ModelFamilies: s.ModelFamilies,
		Tags:          s.Tags,
		AgentIds:      s.AgentIDs,
		Shards:        toSteerInt64s(s.Shards),
		MinFailStreak: int64(s.MinFailStreak),
	}
}

func toProtoSteerDirective(d SteerDirective) protov3.SteerDirectiveSpec {
	return protov3.SteerDirectiveSpec{
		DirectiveId:            d.DirectiveID,
		Epoch:                  d.Epoch,
		Layer:                  int64(d.Layer),
		Op:                     d.Op,
		Selector:               toProtoSteerSelector(d.Selector),
		Priority:               int64(d.Priority),
		PayloadSha256:          d.PayloadSHA256,
		TtlTurns:               int64(d.TTLTurns),
		ExpiresHeight:          d.ExpiresHeight,
		ReasonEmpty:            d.Reason == "",
		ReasonValid:            coordinationText(d.Reason),
		RatificationProtocolId: d.RatificationProtocolID,
		Issuer:                 d.Issuer,
		StructHash:             Hash(d),
	}
}

const maxSteerMatchedBatch = 4096

func isFariSteerStr(s string) bool {
	return len(s) <= 4096 && utf8.ValidString(s)
}

func steerStrSliceFariSafe(xs []string) bool {
	if len(xs) > maxSteerSelectorValues {
		return false
	}
	for _, x := range xs {
		if !isFariSteerStr(x) {
			return false
		}
	}
	return true
}

func steerDimHas(dim []string, val string) bool {
	if len(dim) == 0 {
		return true
	}
	if !isFariSteerStr(val) {
		return slices.Contains(dim, val)
	}
	var chunk []string
	for _, x := range dim {
		if !isFariSteerStr(x) {
			continue
		}
		chunk = append(chunk, x)
		if len(chunk) == maxSteerSelectorValues {
			if ok, err := protov3.TrySteerSelectorMatches(protov3.SteerSelectorSpec{Roles: chunk}, protov3.AgentProfileSpec{Role: val}); err == nil && ok {
				return true
			}
			chunk = chunk[:0]
		}
	}
	if len(chunk) > 0 {
		if ok, err := protov3.TrySteerSelectorMatches(protov3.SteerSelectorSpec{Roles: chunk}, protov3.AgentProfileSpec{Role: val}); err == nil && ok {
			return true
		}
	}
	return false
}

func steerShardsHas(shards []int, val int) bool {
	if len(shards) == 0 {
		return true
	}
	for i := 0; i < len(shards); i += maxSteerSelectorValues {
		end := min(i+maxSteerSelectorValues, len(shards))
		if ok, err := protov3.TrySteerSelectorMatches(protov3.SteerSelectorSpec{Shards: toSteerInt64s(shards[i:end])}, protov3.AgentProfileSpec{Shard: int64(val)}); err == nil && ok {
			return true
		}
	}
	return false
}

func steerTagsIntersect(selTags, profTags []string) bool {
	if len(selTags) == 0 {
		return true
	}
	if len(profTags) == 0 {
		return false
	}
	var safeSel, rawSel []string
	for _, t := range selTags {
		if isFariSteerStr(t) {
			safeSel = append(safeSel, t)
		} else {
			rawSel = append(rawSel, t)
		}
	}
	var safeProf []string
	for _, t := range profTags {
		if isFariSteerStr(t) {
			safeProf = append(safeProf, t)
		} else if len(rawSel) > 0 && slices.Contains(rawSel, t) {
			return true
		}
	}
	for i := 0; i < len(safeSel); i += maxSteerSelectorValues {
		sEnd := min(i+maxSteerSelectorValues, len(safeSel))
		sChunk := safeSel[i:sEnd]
		for j := 0; j < len(safeProf); j += maxSteerSelectorValues {
			pEnd := min(j+maxSteerSelectorValues, len(safeProf))
			if ok, err := protov3.TrySteerSelectorMatches(protov3.SteerSelectorSpec{Tags: sChunk}, protov3.AgentProfileSpec{Tags: safeProf[j:pEnd]}); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// Matches reports whether p falls inside the selector.
func (s SteerSelector) Matches(p AgentProfile) bool {
	pSpec := protov3.AgentProfileSpec{
		Shard:      int64(p.Shard),
		FailStreak: int64(p.FailStreak),
	}
	fast := len(s.Shards) <= maxSteerSelectorValues
	if len(s.Roles) > 0 {
		fast = fast && steerStrSliceFariSafe(s.Roles) && isFariSteerStr(p.Role)
		pSpec.Role = p.Role
	}
	if len(s.MicroRoles) > 0 {
		fast = fast && steerStrSliceFariSafe(s.MicroRoles) && isFariSteerStr(p.MicroRole)
		pSpec.MicroRole = p.MicroRole
	}
	if len(s.Subsystems) > 0 {
		fast = fast && steerStrSliceFariSafe(s.Subsystems) && isFariSteerStr(p.Subsystem)
		pSpec.Subsystem = p.Subsystem
	}
	if len(s.ModelFamilies) > 0 {
		fast = fast && steerStrSliceFariSafe(s.ModelFamilies) && isFariSteerStr(p.ModelFamily)
		pSpec.ModelFamily = p.ModelFamily
	}
	if len(s.AgentIDs) > 0 {
		fast = fast && steerStrSliceFariSafe(s.AgentIDs) && isFariSteerStr(p.AgentID)
		pSpec.AgentId = p.AgentID
	}
	if len(s.Tags) > 0 {
		fast = fast && steerStrSliceFariSafe(s.Tags) && steerStrSliceFariSafe(p.Tags)
		pSpec.Tags = p.Tags
	}
	if fast {
		ok, err := protov3.TrySteerSelectorMatches(toProtoSteerSelector(s), pSpec)
		if err == nil {
			return ok
		}
	}
	if !steerDimHas(s.Roles, p.Role) || !steerDimHas(s.MicroRoles, p.MicroRole) ||
		!steerDimHas(s.Subsystems, p.Subsystem) || !steerDimHas(s.ModelFamilies, p.ModelFamily) ||
		!steerDimHas(s.AgentIDs, p.AgentID) || !steerShardsHas(s.Shards, p.Shard) ||
		!steerTagsIntersect(s.Tags, p.Tags) {
		return false
	}
	ok, err := protov3.TrySteerSelectorMatches(
		protov3.SteerSelectorSpec{MinFailStreak: int64(s.MinFailStreak)},
		protov3.AgentProfileSpec{FailStreak: int64(p.FailStreak)},
	)
	return err == nil && ok
}

func (s SteerSelector) valid() bool {
	if len(s.Roles) > maxSteerSelectorValues || len(s.MicroRoles) > maxSteerSelectorValues ||
		len(s.Subsystems) > maxSteerSelectorValues || len(s.ModelFamilies) > maxSteerSelectorValues ||
		len(s.Tags) > maxSteerSelectorValues || len(s.AgentIDs) > maxSteerSelectorValues ||
		len(s.Shards) > maxSteerSelectorValues {
		return false
	}
	ok, err := protov3.TryValidateSteerSelector(toProtoSteerSelector(s))
	return err == nil && ok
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
	if len(d.Selector.Roles) > maxSteerSelectorValues || len(d.Selector.MicroRoles) > maxSteerSelectorValues ||
		len(d.Selector.Subsystems) > maxSteerSelectorValues || len(d.Selector.ModelFamilies) > maxSteerSelectorValues ||
		len(d.Selector.Tags) > maxSteerSelectorValues || len(d.Selector.AgentIDs) > maxSteerSelectorValues ||
		len(d.Selector.Shards) > maxSteerSelectorValues {
		return ErrSteerDirective
	}
	code, err := protov3.TryValidateSteerDirective(toProtoSteerDirective(d))
	if err != nil {
		return ErrSteerDirective
	}
	switch code {
	case 0:
		return nil
	case 1:
		return ErrConstitutionalLock
	default:
		return ErrSteerDirective
	}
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
	if len(a.AllowedShards) <= maxSteerSelectorValues && len(d.Selector.Shards) <= maxSteerSelectorValues {
		ok, err := protov3.TrySteerAuthorityCovers(toSteerInt64s(a.AllowedShards), int64(a.MaxLayer), int64(d.Layer), toSteerInt64s(d.Selector.Shards))
		return err == nil && ok
	}
	layerOK, err := protov3.TrySteerAuthorityCovers(nil, int64(a.MaxLayer), int64(d.Layer), nil)
	if err != nil || !layerOK {
		return false
	}
	if len(a.AllowedShards) == 0 {
		return true
	}
	if len(d.Selector.Shards) == 0 {
		return false
	}
	allowedSet := make(map[int]bool, len(a.AllowedShards))
	for _, sh := range a.AllowedShards {
		allowedSet[sh] = true
	}
	for i := 0; i < len(d.Selector.Shards); i += maxSteerSelectorValues {
		end := min(i+maxSteerSelectorValues, len(d.Selector.Shards))
		chunk := d.Selector.Shards[i:end]
		batchAllowed := make([]int64, 0, len(chunk))
		seen := make(map[int]bool, len(chunk))
		for _, sh := range chunk {
			if allowedSet[sh] && !seen[sh] {
				batchAllowed = append(batchAllowed, int64(sh))
				seen[sh] = true
			}
		}
		if len(batchAllowed) == 0 {
			return false
		}
		ok, err := protov3.TrySteerAuthorityCovers(batchAllowed, int64(a.MaxLayer), int64(d.Layer), toSteerInt64s(chunk))
		if err != nil || !ok {
			return false
		}
	}
	return true
}

func appendContextLayers(dst []ContextLayer, raw []protov3.ContextLayerSpec) []ContextLayer {
	for _, l := range raw {
		dst = append(dst, ContextLayer{
			Layer:         int(l.Layer),
			DirectiveID:   l.DirectiveId,
			PayloadSHA256: l.PayloadSha256,
			Priority:      int(l.Priority),
		})
	}
	return dst
}

// ContextLayer is one admitted entry of an agent's effective context stack.
type ContextLayer struct {
	Layer         int
	DirectiveID   string
	PayloadSHA256 string
	Priority      int
}

// ComposeContextStack derives one agent's layered context from already
// verified directives.
func ComposeContextStack(l0SHA256 string, directives []SteerDirective, p AgentProfile) ([]ContextLayer, string) {
	matched := make([]protov3.MatchedSteerEntry, 0, len(directives))
	for _, d := range directives {
		if d.validate() != nil || !d.Selector.Matches(p) {
			continue
		}
		matched = append(matched, protov3.MatchedSteerEntry{
			DirectiveId:   d.DirectiveID,
			Epoch:         d.Epoch,
			Layer:         int64(d.Layer),
			Op:            d.Op,
			Priority:      int64(d.Priority),
			PayloadSha256: d.PayloadSHA256,
			StructHash:    Hash(d),
		})
	}
	if len(matched) > maxSteerMatchedBatch {
		current := make(map[string]protov3.MatchedSteerEntry, len(matched))
		revoked := make(map[string]uint64)
		for _, e := range matched {
			if e.Op == SteerRevoke {
				if prev, ok := revoked[e.DirectiveId]; !ok || e.Epoch > prev {
					revoked[e.DirectiveId] = e.Epoch
				}
				continue
			}
			if old, ok := current[e.DirectiveId]; !ok || protov3.NewerSteerEntry(e, old) {
				current[e.DirectiveId] = e
			}
		}
		kept := make([]protov3.MatchedSteerEntry, 0, len(current))
		for id, e := range current {
			if re, ok := revoked[id]; ok && e.Epoch <= re {
				continue
			}
			kept = append(kept, e)
		}
		matched = kept
	}
	var layers []ContextLayer
	if len(matched) <= maxSteerMatchedBatch {
		rawLayers, err := protov3.TryComposeMatchedStack(matched)
		if err != nil {
			panic("nex: ComposeContextStack Fari boundary invariant violated: " + err.Error())
		}
		layers = appendContextLayers(make([]ContextLayer, 0, len(rawLayers)), rawLayers)
	} else {
		var byLayer [maxSteerLayer + 1][]protov3.MatchedSteerEntry
		for _, e := range matched {
			if e.Layer >= minSteerLayer && e.Layer <= maxSteerLayer {
				byLayer[e.Layer] = append(byLayer[e.Layer], e)
			}
		}
		layers = make([]ContextLayer, 0, len(matched))
		for layerIdx := minSteerLayer; layerIdx <= maxSteerLayer; layerIdx++ {
			bucket := byLayer[layerIdx]
			if len(bucket) == 0 {
				continue
			}
			slices.SortFunc(bucket, func(a, b protov3.MatchedSteerEntry) int {
				return int(protov3.CmpMatchedEntry(a, b))
			})
			var hasWinner bool
			var winID string
			var winPrio int64
			for _, e := range bucket {
				if e.Op == SteerReplace {
					hasWinner = true
					winID = e.DirectiveId
					winPrio = e.Priority
					break
				}
			}
			for i := 0; i < len(bucket); i += maxSteerMatchedBatch {
				end := min(i+maxSteerMatchedBatch, len(bucket))
				rawChunk, err := protov3.TryFilterMatchedLayerChunk(bucket[i:end], hasWinner, winID, winPrio)
				if err != nil {
					panic("nex: ComposeContextStack layer chunk Fari invariant violated: " + err.Error())
				}
				layers = appendContextLayers(layers, rawChunk)
			}
		}
	}
	return layers, Hash(struct {
		Domain string
		L0     string
		Layers []ContextLayer
	}{effectiveContextDomain, l0SHA256, layers})
}
