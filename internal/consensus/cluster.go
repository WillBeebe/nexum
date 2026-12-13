// Package consensus implements Nexum v3 Tier-2 multi-authority consensus
// primitives: pluggable Raft Majority and HotStuff-style BFT two-phase
// (PrepareQC lock + CommitQC) quorum certificates, hash-chained EpochCommits,
// Ed25519 domain-separated Proposal/Vote/ViewChange transcripts, same-view and
// cross-view lock-violation equivocation detection & slashing proofs, per-authority
// AuthoritySigner safety enforcement, and a deterministic consensus Cluster engine.
package consensus

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// ProposalDomain separates Ed25519 proposal transcripts from all other Nexum signatures.
	ProposalDomain = "nexum/consensus/proposal/v3\x00"
	// VoteDomain separates Ed25519 vote transcripts from all other Nexum signatures.
	VoteDomain = "nexum/consensus/vote/v3\x00"
	// CommitDomain separates canonical EpochCommit header hashes.
	CommitDomain = "nexum/consensus/commit/v3\x00"
	// ValueDomain separates view-independent epoch value commitments.
	ValueDomain = "nexum/consensus/value/v3\x00"
	// QCDomain separates canonical QuorumCertificate header hashes.
	QCDomain = "nexum/consensus/qc/v3\x00"
	// ViewChangeDomain separates Ed25519 view-change vote transcripts.
	ViewChangeDomain = "nexum/consensus/view-change/v3\x00"
	// EquivocationDomain separates canonical EquivocationEvidence proof hashes.
	EquivocationDomain = "nexum/consensus/equivocation/v3\x00"
	// AuthoritySetDomain separates canonical AuthoritySet identity hashes.
	AuthoritySetDomain = "nexum/consensus/authority-set/v3\x00"

	// GenesisPrevCommitHash is the mandatory PrevCommitHash for height-1 commits.
	GenesisPrevCommitHash = "0000000000000000000000000000000000000000000000000000000000000000"

	// MaxAuthorityMembers bounds the authority set size to prevent quadratic DoS.
	MaxAuthorityMembers = 256
	// MaxClusterIDLen bounds cluster identifiers.
	MaxClusterIDLen = 128
	// MaxAuthorityIDLen bounds authority member identifiers.
	MaxAuthorityIDLen = 128
	// MaxJustifyChainDepth bounds recursive JustifyQC verification to prevent stack/CPU DoS.
	MaxJustifyChainDepth = 64
	// DefaultEquivocationWindowHeights bounds retained height history in EquivocationDetector.
	DefaultEquivocationWindowHeights uint64 = 256
)

// QuorumMode selects the fault-tolerance quorum formula for an AuthoritySet.
type QuorumMode string

const (
	// QuorumMajority enforces Raft crash-fault majority: floor(n/2) + 1.
	QuorumMajority QuorumMode = "raft_majority"
	// QuorumBFT enforces HotStuff-style Byzantine quorum: ceil((2n+1)/3) = n - floor((n-1)/3).
	QuorumBFT QuorumMode = "hotstuff_bft"
)

// VotePhase identifies the two consensus phases required for cross-view safety:
//   - PhasePrepare locks authorities on a PrepareQC before anyone can commit.
//   - PhaseCommit finalizes an EpochCommit bound to a verified PrepareQC.
type VotePhase string

const (
	PhasePrepare VotePhase = "prepare"
	PhaseCommit  VotePhase = "commit"
)

var (
	ErrInvalidQuorumMode   = errors.New("consensus: invalid quorum mode")
	ErrInvalidPhase        = errors.New("consensus: invalid vote phase")
	ErrEmptyAuthoritySet   = errors.New("consensus: authority set must be non-empty")
	ErrInvalidAuthority    = errors.New("consensus: invalid authority member or duplicate id/key")
	ErrInvalidClusterID    = errors.New("consensus: invalid cluster ID")
	ErrInvalidHash         = errors.New("consensus: invalid lowercase SHA-256 hex digest")
	ErrInvalidTimestamp    = errors.New("consensus: invalid UTC timestamp")
	ErrInvalidProposal     = errors.New("consensus: invalid proposal")
	ErrInvalidVote         = errors.New("consensus: invalid vote")
	ErrInvalidViewChange   = errors.New("consensus: invalid view-change vote")
	ErrInvalidSignature    = errors.New("consensus: invalid Ed25519 signature")
	ErrUnknownAuthority    = errors.New("consensus: signer not in authority set")
	ErrDuplicateSigner     = errors.New("consensus: duplicate signer")
	ErrUnsortedSigners     = errors.New("consensus: signatures must be strictly sorted by authority ID")
	ErrInsufficientQuorum  = errors.New("consensus: insufficient quorum signatures")
	ErrInvalidQuorumCert   = errors.New("consensus: invalid quorum certificate")
	ErrInvalidEpochCommit  = errors.New("consensus: invalid epoch commit")
	ErrBrokenEpochChain    = errors.New("consensus: broken epoch commit chain or non-monotonic sequence")
	ErrEmptyEpochChain     = errors.New("consensus: epoch commit chain is empty")
	ErrNotLeader           = errors.New("consensus: proposer is not leader for view")
	ErrStaleView           = errors.New("consensus: stale or non-monotonic view")
	ErrStaleHeight         = errors.New("consensus: height does not match expected next height")
	ErrPrevCommitMismatch  = errors.New("consensus: previous commit hash mismatch")
	ErrProposalMismatch    = errors.New("consensus: vote does not match active proposal")
	ErrProposalConflict    = errors.New("consensus: active proposal already exists for current round")
	ErrNoActiveProposal    = errors.New("consensus: no active proposal for current round")
	ErrMissingPrepareQC    = errors.New("consensus: commit vote requires a verified PrepareQC")
	ErrSafetyLockViolation = errors.New("consensus: proposal or vote violates HotStuff/Raft safety lock")
	ErrEquivocation        = errors.New("consensus: authority equivocation detected")
	ErrInvalidEquivocation = errors.New("consensus: invalid equivocation evidence")
)

// Validate checks that m is a supported QuorumMode.
func (m QuorumMode) Validate() error {
	switch m {
	case QuorumMajority, QuorumBFT:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidQuorumMode, string(m))
	}
}

// Validate checks that p is PhasePrepare or PhaseCommit.
func (p VotePhase) Validate() error {
	switch p {
	case PhasePrepare, PhaseCommit:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidPhase, string(p))
	}
}

// QuorumSizeFor computes the required quorum threshold for n authorities under mode.
//   - QuorumMajority (Raft): floor(n/2) + 1
//   - QuorumBFT (HotStuff): ceil((2n+1)/3) = n - floor((n-1)/3)
func QuorumSizeFor(n int, mode QuorumMode) (int, error) {
	if n <= 0 {
		return 0, ErrEmptyAuthoritySet
	}
	switch mode {
	case QuorumMajority:
		return n/2 + 1, nil
	case QuorumBFT:
		return n - (n-1)/3, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrInvalidQuorumMode, string(mode))
	}
}

// MaxFaultsFor returns the maximum tolerable faults f for n authorities under mode.
//   - QuorumMajority (crash faults): floor((n-1)/2)
//   - QuorumBFT (Byzantine faults): floor((n-1)/3)
func MaxFaultsFor(n int, mode QuorumMode) (int, error) {
	if n <= 0 {
		return 0, ErrEmptyAuthoritySet
	}
	switch mode {
	case QuorumMajority:
		return (n - 1) / 2, nil
	case QuorumBFT:
		return (n - 1) / 3, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrInvalidQuorumMode, string(mode))
	}
}

// AuthorityMember identifies one consensus authority by stable ID and Ed25519 public key.
type AuthorityMember struct {
	ID     string            `json:"id"`
	PubKey ed25519.PublicKey `json:"pub_key"`
}

// Clone returns a deep copy of m.
func (m AuthorityMember) Clone() AuthorityMember {
	return AuthorityMember{
		ID:     m.ID,
		PubKey: slices.Clone(m.PubKey),
	}
}

// AuthoritySet is a canonically sorted set of unique Ed25519 authorities.
type AuthoritySet struct {
	Members []AuthorityMember `json:"members"`
}

// NewAuthoritySet validates, clones, and canonically sorts members by ID.
// Duplicate IDs, duplicate public keys, empty IDs, and malformed Ed25519 keys are rejected.
func NewAuthoritySet(members []AuthorityMember) (AuthoritySet, error) {
	if len(members) == 0 {
		return AuthoritySet{}, ErrEmptyAuthoritySet
	}
	if len(members) > MaxAuthorityMembers {
		return AuthoritySet{}, fmt.Errorf("%w: %d exceeds max %d", ErrInvalidAuthority, len(members), MaxAuthorityMembers)
	}
	cloned := make([]AuthorityMember, len(members))
	for i, m := range members {
		if err := validateAuthorityID(m.ID); err != nil {
			return AuthoritySet{}, err
		}
		if err := validateEd25519PubKey(m.PubKey); err != nil {
			return AuthoritySet{}, fmt.Errorf("%w: member %q: %v", ErrInvalidAuthority, m.ID, err)
		}
		cloned[i] = m.Clone()
	}
	slices.SortFunc(cloned, func(a, b AuthorityMember) int {
		return cmp.Compare(a.ID, b.ID)
	})
	set := AuthoritySet{Members: cloned}
	if err := set.Validate(); err != nil {
		return AuthoritySet{}, err
	}
	return set, nil
}

// Validate checks that s is non-empty, within bounds, strictly sorted by ID,
// and free of duplicate IDs, duplicate public keys, or invalid keys.
func (s AuthoritySet) Validate() error {
	if len(s.Members) == 0 {
		return ErrEmptyAuthoritySet
	}
	if len(s.Members) > MaxAuthorityMembers {
		return fmt.Errorf("%w: %d exceeds max %d", ErrInvalidAuthority, len(s.Members), MaxAuthorityMembers)
	}
	const linearScanCutoff = 16
	var seenKeys map[[ed25519.PublicKeySize]byte]string
	if len(s.Members) > linearScanCutoff {
		seenKeys = make(map[[ed25519.PublicKeySize]byte]string, len(s.Members))
	}
	for i, m := range s.Members {
		if err := validateAuthorityID(m.ID); err != nil {
			return err
		}
		if err := validateEd25519PubKey(m.PubKey); err != nil {
			return fmt.Errorf("%w: member %q: %v", ErrInvalidAuthority, m.ID, err)
		}
		if i > 0 {
			prev := s.Members[i-1].ID
			if m.ID == prev {
				return fmt.Errorf("%w: duplicate authority ID %q", ErrInvalidAuthority, m.ID)
			}
			if m.ID < prev {
				return fmt.Errorf("%w: authority set is not canonically sorted (%q before %q)", ErrInvalidAuthority, prev, m.ID)
			}
		}
		if seenKeys != nil {
			var keyArr [ed25519.PublicKeySize]byte
			copy(keyArr[:], m.PubKey)
			if existing, dup := seenKeys[keyArr]; dup {
				return fmt.Errorf("%w: duplicate public key shared by %q and %q", ErrInvalidAuthority, existing, m.ID)
			}
			seenKeys[keyArr] = m.ID
		} else {
			for j := 0; j < i; j++ {
				if bytes.Equal(s.Members[j].PubKey, m.PubKey) {
					return fmt.Errorf("%w: duplicate public key shared by %q and %q", ErrInvalidAuthority, s.Members[j].ID, m.ID)
				}
			}
		}
	}
	return nil
}

// Clone returns a deep copy of s.
func (s AuthoritySet) Clone() AuthoritySet {
	if len(s.Members) == 0 {
		return AuthoritySet{}
	}
	out := make([]AuthorityMember, len(s.Members))
	for i, m := range s.Members {
		out[i] = m.Clone()
	}
	return AuthoritySet{Members: out}
}

// Len returns the number of members in s.
func (s AuthoritySet) Len() int {
	return len(s.Members)
}

func (s AuthoritySet) memberByID(id string) (AuthorityMember, bool) {
	idx, ok := slices.BinarySearchFunc(s.Members, id, func(m AuthorityMember, target string) int {
		return cmp.Compare(m.ID, target)
	})
	if ok {
		return s.Members[idx], true
	}
	for _, m := range s.Members {
		if m.ID == id {
			return m, true
		}
	}
	return AuthorityMember{}, false
}

// Lookup returns a cloned AuthorityMember matching id, if present.
func (s AuthoritySet) Lookup(id string) (AuthorityMember, bool) {
	m, ok := s.memberByID(id)
	if !ok {
		return AuthorityMember{}, false
	}
	return m.Clone(), true
}

// Contains reports whether id is a member of s.
func (s AuthoritySet) Contains(id string) bool {
	_, ok := s.memberByID(id)
	return ok
}

// QuorumSize returns the required quorum size for s under mode.
func (s AuthoritySet) QuorumSize(mode QuorumMode) (int, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	return QuorumSizeFor(len(s.Members), mode)
}

// MaxFaults returns the maximum tolerable faults for s under mode.
func (s AuthoritySet) MaxFaults(mode QuorumMode) (int, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	return MaxFaultsFor(len(s.Members), mode)
}

func (s AuthoritySet) leaderIDForView(view uint64) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	idx := view % uint64(len(s.Members))
	return s.Members[idx].ID, nil
}

// LeaderForView deterministically selects the leader for view using canonical round-robin order.
func (s AuthoritySet) LeaderForView(view uint64) (AuthorityMember, error) {
	if err := s.Validate(); err != nil {
		return AuthorityMember{}, err
	}
	idx := view % uint64(len(s.Members))
	return s.Members[idx].Clone(), nil
}

// Hash returns the domain-separated SHA-256 hex digest of the canonical AuthoritySet.
func (s AuthoritySet) Hash() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	var stack [1024]byte
	buf := stack[:0]
	buf = append(buf, AuthoritySetDomain...)
	buf = append(buf, `{"members":[`...)
	for i, m := range s.Members {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"id":`...)
		buf = appendJSONString(buf, m.ID)
		buf = append(buf, `,"pub_key":"`...)
		buf = base64.StdEncoding.AppendEncode(buf, m.PubKey)
		buf = append(buf, `"}`...)
	}
	buf = append(buf, "]}"...)
	return encodeDigestHex(sha256.Sum256(buf)), nil
}

// Proposal is a leader-signed consensus proposal for a monotonic (View, Height) epoch.
// When re-proposing a value locked by a prior PrepareQC (highQC from view change),
// JustifyQC carries that PrepareQC and is cryptographically bound into the signature.
type Proposal struct {
	ClusterID      string             `json:"cluster_id"`
	QuorumMode     QuorumMode         `json:"quorum_mode"`
	View           uint64             `json:"view"`
	Height         uint64             `json:"height"`
	PrevCommitHash string             `json:"prev_commit_hash"`
	StateRoot      string             `json:"state_root"`
	PayloadHash    string             `json:"payload_hash"`
	TimestampUTC   time.Time          `json:"timestamp_utc"`
	JustifyQC      *QuorumCertificate `json:"justify_qc,omitempty"`
	ProposerID     string             `json:"proposer_id"`
	Signature      []byte             `json:"signature"`
}

// Clone returns a deep copy of p.
func (p Proposal) Clone() Proposal {
	out := p
	out.TimestampUTC = normalizeTimeIfUTC(p.TimestampUTC)
	if p.JustifyQC != nil {
		qc := p.JustifyQC.Clone()
		out.JustifyQC = &qc
	}
	out.Signature = slices.Clone(p.Signature)
	return out
}

// ValueDigest returns the view-independent SHA-256 digest of p's epoch value
// (ClusterID, QuorumMode, Height, PrevCommitHash, StateRoot, PayloadHash, TimestampUTC).
func (p Proposal) ValueDigest() (string, error) {
	sum, err := p.valueDigestBytes()
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func (p Proposal) valueDigestBytes() ([sha256.Size]byte, error) {
	if err := validateProposalHeader(p); err != nil {
		return [sha256.Size]byte{}, err
	}
	return hashValueHeader(p.ClusterID, p.QuorumMode, p.Height, p.PrevCommitHash, p.StateRoot, p.PayloadHash, p.TimestampUTC), nil
}

// TargetDigest returns the view- and justification-bound SHA-256 digest of p's proposal target.
func (p Proposal) TargetDigest() (string, error) {
	sum, err := p.targetDigestBytes()
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func (p Proposal) targetDigestBytes() ([sha256.Size]byte, error) {
	if err := validateProposalHeader(p); err != nil {
		return [sha256.Size]byte{}, err
	}
	jView, jHash, err := justifyFieldsFromQC(p.JustifyQC)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: justify_qc: %v", ErrInvalidProposal, err)
	}
	return hashQCHeader(p.ClusterID, p.QuorumMode, PhasePrepare, p.View, p.Height, p.PrevCommitHash, p.StateRoot, p.PayloadHash, p.TimestampUTC, jView, jHash), nil
}

// Vote is an authority's Ed25519-signed vote in either PhasePrepare or PhaseCommit.
//   - PhasePrepare votes bind JustifyView/JustifyQCHash to a cryptographically verified
//     PrepareQC carried in JustifyQC (both zero/empty when JustifyQC == nil).
//   - PhaseCommit votes MUST carry the verified PrepareQC in JustifyQC with
//     JustifyView == View and JustifyQCHash == PrepareQC.Hash().
type Vote struct {
	ClusterID      string             `json:"cluster_id"`
	QuorumMode     QuorumMode         `json:"quorum_mode"`
	Phase          VotePhase          `json:"phase"`
	View           uint64             `json:"view"`
	Height         uint64             `json:"height"`
	PrevCommitHash string             `json:"prev_commit_hash"`
	StateRoot      string             `json:"state_root"`
	PayloadHash    string             `json:"payload_hash"`
	TimestampUTC   time.Time          `json:"timestamp_utc"`
	JustifyView    uint64             `json:"justify_view,omitempty"`
	JustifyQCHash  string             `json:"justify_qc_hash,omitempty"`
	JustifyQC      *QuorumCertificate `json:"justify_qc,omitempty"`
	VoterID        string             `json:"voter_id"`
	Signature      []byte             `json:"signature"`
}

// Clone returns a deep copy of v.
func (v Vote) Clone() Vote {
	out := v
	out.TimestampUTC = normalizeTimeIfUTC(v.TimestampUTC)
	if v.JustifyQC != nil {
		qc := v.JustifyQC.cloneDepth(0)
		out.JustifyQC = &qc
	}
	out.Signature = slices.Clone(v.Signature)
	return out
}

// ValueDigest returns the view-independent SHA-256 digest of the epoch value voted on.
func (v Vote) ValueDigest() (string, error) {
	sum, err := v.valueDigestBytes()
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func (v Vote) valueDigestBytes() ([sha256.Size]byte, error) {
	if err := validateVoteHeader(v); err != nil {
		return [sha256.Size]byte{}, err
	}
	return hashValueHeader(v.ClusterID, v.QuorumMode, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC), nil
}

// TargetDigest returns the canonical SHA-256 digest of v's full phase/view/value/justification target.
func (v Vote) TargetDigest() (string, error) {
	sum, err := v.targetDigestBytes()
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func (v Vote) targetDigestBytes() ([sha256.Size]byte, error) {
	if err := validateVoteHeader(v); err != nil {
		return [sha256.Size]byte{}, err
	}
	return hashQCHeader(v.ClusterID, v.QuorumMode, v.Phase, v.View, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC, v.JustifyView, v.JustifyQCHash), nil
}

// ViewChangeVote is an authority's signed vote to advance the cluster to NewView.
// LockedQC carries the voter's highest verified PrepareQC for CommittedHeight+1 (if any),
// and its view + canonical hash are cryptographically bound into the signature so a
// malicious relay cannot strip a voter's lock during view change.
type ViewChangeVote struct {
	ClusterID       string             `json:"cluster_id"`
	QuorumMode      QuorumMode         `json:"quorum_mode"`
	NewView         uint64             `json:"new_view"`
	CommittedHeight uint64             `json:"committed_height"`
	HeadCommitHash  string             `json:"head_commit_hash"`
	LockedQC        *QuorumCertificate `json:"locked_qc,omitempty"`
	VoterID         string             `json:"voter_id"`
	Signature       []byte             `json:"signature"`
}

// Clone returns a deep copy of v.
func (v ViewChangeVote) Clone() ViewChangeVote {
	out := v
	if v.LockedQC != nil {
		qc := v.LockedQC.Clone()
		out.LockedQC = &qc
	}
	out.Signature = slices.Clone(v.Signature)
	return out
}

// AuthoritySignature binds a member authority ID to its Ed25519 vote signature.
type AuthoritySignature struct {
	AuthorityID string `json:"authority_id"`
	Signature   []byte `json:"signature"`
}

// Clone returns a deep copy of s.
func (s AuthoritySignature) Clone() AuthoritySignature {
	return AuthoritySignature{
		AuthorityID: s.AuthorityID,
		Signature:   slices.Clone(s.Signature),
	}
}

// QuorumCertificate proves that a valid quorum of authorities signed the exact
// domain-separated vote transcript for a PhasePrepare or PhaseCommit target.
// Any non-zero justification (JustifyView/JustifyQCHash) MUST be backed by a
// recursively verified quorum-certified JustifyQC.
type QuorumCertificate struct {
	ClusterID      string               `json:"cluster_id"`
	QuorumMode     QuorumMode           `json:"quorum_mode"`
	Phase          VotePhase            `json:"phase"`
	View           uint64               `json:"view"`
	Height         uint64               `json:"height"`
	PrevCommitHash string               `json:"prev_commit_hash"`
	StateRoot      string               `json:"state_root"`
	PayloadHash    string               `json:"payload_hash"`
	TimestampUTC   time.Time            `json:"timestamp_utc"`
	JustifyView    uint64               `json:"justify_view,omitempty"`
	JustifyQCHash  string               `json:"justify_qc_hash,omitempty"`
	JustifyQC      *QuorumCertificate   `json:"justify_qc,omitempty"`
	Signatures     []AuthoritySignature `json:"signatures"`
}

// Clone returns a deep copy of qc.
func (qc QuorumCertificate) Clone() QuorumCertificate {
	return qc.cloneDepth(0)
}

func (qc QuorumCertificate) cloneDepth(depth int) QuorumCertificate {
	out := qc
	out.TimestampUTC = normalizeTimeIfUTC(qc.TimestampUTC)
	if qc.JustifyQC != nil && depth <= MaxJustifyChainDepth+1 {
		child := qc.JustifyQC.cloneDepth(depth + 1)
		out.JustifyQC = &child
	} else {
		out.JustifyQC = nil
	}
	out.Signatures = cloneAuthoritySignatures(qc.Signatures)
	return out
}

// ValueDigest returns the view-independent SHA-256 digest of qc's epoch value.
func (qc QuorumCertificate) ValueDigest() (string, error) {
	sum, err := qc.valueDigestBytes()
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func (qc QuorumCertificate) valueDigestBytes() ([sha256.Size]byte, error) {
	if err := validateCommitHeaderFields(qc.ClusterID, qc.QuorumMode, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %v", ErrInvalidQuorumCert, err)
	}
	return hashValueHeader(qc.ClusterID, qc.QuorumMode, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC), nil
}

// Hash returns the canonical signer-subset-independent SHA-256 hex digest of qc's header.
func (qc QuorumCertificate) Hash() (string, error) {
	sum, err := qc.hashBytes()
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func (qc QuorumCertificate) hashBytes() ([sha256.Size]byte, error) {
	if err := validateQCHeader(qc); err != nil {
		return [sha256.Size]byte{}, err
	}
	return hashQCHeader(qc.ClusterID, qc.QuorumMode, qc.Phase, qc.View, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC, qc.JustifyView, qc.JustifyQCHash), nil
}

// NewEpochCommit assembles a hash-chained EpochCommit from a matching pair of
// verified PrepareQC (PhasePrepare) and CommitQC (PhaseCommit bound to PrepareQC).
func NewEpochCommit(prepareQC, commitQC QuorumCertificate) (EpochCommit, error) {
	if prepareQC.Phase != PhasePrepare {
		return EpochCommit{}, fmt.Errorf("%w: prepareQC phase must be %q", ErrInvalidEpochCommit, PhasePrepare)
	}
	if commitQC.Phase != PhaseCommit {
		return EpochCommit{}, fmt.Errorf("%w: commitQC phase must be %q", ErrInvalidEpochCommit, PhaseCommit)
	}
	prepHash, err := prepareQC.hashBytes()
	if err != nil {
		return EpochCommit{}, fmt.Errorf("%w: prepareQC: %v", ErrInvalidEpochCommit, err)
	}
	if commitQC.JustifyView != prepareQC.View || !digestHexEqual(prepHash, commitQC.JustifyQCHash) {
		return EpochCommit{}, fmt.Errorf("%w: commitQC is not bound to prepareQC", ErrInvalidEpochCommit)
	}
	prepVal, err := prepareQC.valueDigestBytes()
	if err != nil {
		return EpochCommit{}, err
	}
	commitVal, err := commitQC.valueDigestBytes()
	if err != nil {
		return EpochCommit{}, err
	}
	if prepVal != commitVal || prepareQC.View != commitQC.View {
		return EpochCommit{}, fmt.Errorf("%w: prepareQC and commitQC header mismatch", ErrInvalidEpochCommit)
	}
	c := EpochCommit{
		ClusterID:      commitQC.ClusterID,
		QuorumMode:     commitQC.QuorumMode,
		View:           commitQC.View,
		Height:         commitQC.Height,
		PrevCommitHash: commitQC.PrevCommitHash,
		StateRoot:      commitQC.StateRoot,
		PayloadHash:    commitQC.PayloadHash,
		TimestampUTC:   normalizeTimeIfUTC(commitQC.TimestampUTC),
		PrepareQC:      prepareQC.Clone(),
		Signatures:     cloneAuthoritySignatures(commitQC.Signatures),
	}
	h, err := ComputeCommitHash(c)
	if err != nil {
		return EpochCommit{}, err
	}
	c.CommitHash = h
	return c, nil
}

// EpochCommit is a hash-chained, two-phase quorum-certified state commitment at (View, Height).
// PrepareQC proves a quorum locked on this value prior to commit; Signatures are the sorted
// unique PhaseCommit quorum signatures bound to PrepareQC. CommitHash is view-independent over
// the canonical committed value so replicas finalizing the same locked value across a view
// change converge to the identical hash chain.
type EpochCommit struct {
	ClusterID      string               `json:"cluster_id"`
	QuorumMode     QuorumMode           `json:"quorum_mode"`
	View           uint64               `json:"view"`
	Height         uint64               `json:"height"`
	PrevCommitHash string               `json:"prev_commit_hash"`
	StateRoot      string               `json:"state_root"`
	PayloadHash    string               `json:"payload_hash"`
	TimestampUTC   time.Time            `json:"timestamp_utc"`
	PrepareQC      QuorumCertificate    `json:"prepare_qc"`
	Signatures     []AuthoritySignature `json:"signatures"`
	CommitHash     string               `json:"commit_hash"`
}

// Clone returns a deep copy of c.
func (c EpochCommit) Clone() EpochCommit {
	out := c
	out.TimestampUTC = normalizeTimeIfUTC(c.TimestampUTC)
	out.PrepareQC = c.PrepareQC.Clone()
	out.Signatures = cloneAuthoritySignatures(c.Signatures)
	return out
}

// ValueDigest returns the view-independent SHA-256 digest of c's committed epoch value.
func (c EpochCommit) ValueDigest() (string, error) {
	sum, err := c.valueDigestBytes()
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func (c EpochCommit) valueDigestBytes() ([sha256.Size]byte, error) {
	if err := validateCommitHeaderFields(c.ClusterID, c.QuorumMode, c.Height, c.PrevCommitHash, c.StateRoot, c.PayloadHash, c.TimestampUTC); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %v", ErrInvalidEpochCommit, err)
	}
	return hashValueHeader(c.ClusterID, c.QuorumMode, c.Height, c.PrevCommitHash, c.StateRoot, c.PayloadHash, c.TimestampUTC), nil
}

// QC extracts the PhaseCommit QuorumCertificate bound to c.PrepareQC.
func (c EpochCommit) QC() QuorumCertificate {
	prepCopy := c.PrepareQC.Clone()
	prepHash, _ := prepCopy.Hash()
	return QuorumCertificate{
		ClusterID:      c.ClusterID,
		QuorumMode:     c.QuorumMode,
		Phase:          PhaseCommit,
		View:           c.View,
		Height:         c.Height,
		PrevCommitHash: c.PrevCommitHash,
		StateRoot:      c.StateRoot,
		PayloadHash:    c.PayloadHash,
		TimestampUTC:   normalizeTimeIfUTC(c.TimestampUTC),
		JustifyView:    c.View,
		JustifyQCHash:  prepHash,
		JustifyQC:      &prepCopy,
		Signatures:     cloneAuthoritySignatures(c.Signatures),
	}
}

// EquivocationKind distinguishes same-view vote equivocation, same-view proposal
// equivocation, and cross-view HotStuff/Raft lock-violation equivocation proofs.
type EquivocationKind string

const (
	EquivocationVote          EquivocationKind = "vote"
	EquivocationProposal      EquivocationKind = "proposal"
	EquivocationLockViolation EquivocationKind = "lock_violation"
)

// EquivocationEvidence is a self-contained, offline-verifiable slashing proof showing:
//   - EquivocationVote: one authority signed two distinct Votes at the same (ClusterID, Phase, View, Height).
//   - EquivocationProposal: one authority signed two distinct Proposals at the same (ClusterID, View, Height).
//   - EquivocationLockViolation: one authority signed VoteA (PhaseCommit at v1, h, value A, proving lock at v1)
//     and VoteB (PhasePrepare or PhaseCommit at v2 > v1, h, value B != A) with JustifyView <= v1 (no higher PrepareQC).
type EquivocationEvidence struct {
	Kind        EquivocationKind `json:"kind"`
	ClusterID   string           `json:"cluster_id"`
	AuthorityID string           `json:"authority_id"`
	View        uint64           `json:"view"`
	Height      uint64           `json:"height"`
	VoteA       *Vote            `json:"vote_a,omitempty"`
	VoteB       *Vote            `json:"vote_b,omitempty"`
	ProposalA   *Proposal        `json:"proposal_a,omitempty"`
	ProposalB   *Proposal        `json:"proposal_b,omitempty"`
	ProofHash   string           `json:"proof_hash"`
}

// Clone returns a deep copy of e.
func (e EquivocationEvidence) Clone() EquivocationEvidence {
	out := e
	if e.VoteA != nil {
		v := e.VoteA.Clone()
		out.VoteA = &v
	}
	if e.VoteB != nil {
		v := e.VoteB.Clone()
		out.VoteB = &v
	}
	if e.ProposalA != nil {
		p := e.ProposalA.Clone()
		out.ProposalA = &p
	}
	if e.ProposalB != nil {
		p := e.ProposalB.Clone()
		out.ProposalB = &p
	}
	return out
}

// EquivocationError wraps ErrEquivocation together with the offline-verifiable EquivocationEvidence.
type EquivocationError struct {
	Evidence EquivocationEvidence
}

func (e *EquivocationError) Error() string {
	return fmt.Sprintf("%s: kind=%s authority=%s cluster=%s view=%d height=%d proof=%s",
		ErrEquivocation.Error(), e.Evidence.Kind, e.Evidence.AuthorityID,
		e.Evidence.ClusterID, e.Evidence.View, e.Evidence.Height, e.Evidence.ProofHash)
}

func (e *EquivocationError) Unwrap() error {
	return ErrEquivocation
}

type valueHeader struct {
	ClusterID      string     `json:"cluster_id"`
	QuorumMode     QuorumMode `json:"quorum_mode"`
	Height         uint64     `json:"height"`
	PrevCommitHash string     `json:"prev_commit_hash"`
	StateRoot      string     `json:"state_root"`
	PayloadHash    string     `json:"payload_hash"`
	TimestampUTC   string     `json:"timestamp_utc"`
}

type qcHeader struct {
	ClusterID      string     `json:"cluster_id"`
	QuorumMode     QuorumMode `json:"quorum_mode"`
	Phase          VotePhase  `json:"phase"`
	View           uint64     `json:"view"`
	Height         uint64     `json:"height"`
	PrevCommitHash string     `json:"prev_commit_hash"`
	StateRoot      string     `json:"state_root"`
	PayloadHash    string     `json:"payload_hash"`
	TimestampUTC   string     `json:"timestamp_utc"`
	JustifyView    uint64     `json:"justify_view,omitempty"`
	JustifyQCHash  string     `json:"justify_qc_hash,omitempty"`
}

type proposalTranscriptPayload struct {
	ClusterID      string     `json:"cluster_id"`
	QuorumMode     QuorumMode `json:"quorum_mode"`
	View           uint64     `json:"view"`
	Height         uint64     `json:"height"`
	PrevCommitHash string     `json:"prev_commit_hash"`
	StateRoot      string     `json:"state_root"`
	PayloadHash    string     `json:"payload_hash"`
	TimestampUTC   string     `json:"timestamp_utc"`
	JustifyView    uint64     `json:"justify_view,omitempty"`
	JustifyQCHash  string     `json:"justify_qc_hash,omitempty"`
	ProposerID     string     `json:"proposer_id"`
}

type voteTranscriptPayload struct {
	ClusterID      string     `json:"cluster_id"`
	QuorumMode     QuorumMode `json:"quorum_mode"`
	Phase          VotePhase  `json:"phase"`
	View           uint64     `json:"view"`
	Height         uint64     `json:"height"`
	PrevCommitHash string     `json:"prev_commit_hash"`
	StateRoot      string     `json:"state_root"`
	PayloadHash    string     `json:"payload_hash"`
	TimestampUTC   string     `json:"timestamp_utc"`
	JustifyView    uint64     `json:"justify_view,omitempty"`
	JustifyQCHash  string     `json:"justify_qc_hash,omitempty"`
	VoterID        string     `json:"voter_id"`
}

type viewChangeTranscriptPayload struct {
	ClusterID       string     `json:"cluster_id"`
	QuorumMode      QuorumMode `json:"quorum_mode"`
	NewView         uint64     `json:"new_view"`
	CommittedHeight uint64     `json:"committed_height"`
	HeadCommitHash  string     `json:"head_commit_hash"`
	LockedQCView    uint64     `json:"locked_qc_view,omitempty"`
	LockedQCHash    string     `json:"locked_qc_hash,omitempty"`
	VoterID         string     `json:"voter_id"`
}

type equivocationHashPayload struct {
	Kind        EquivocationKind `json:"kind"`
	ClusterID   string           `json:"cluster_id"`
	AuthorityID string           `json:"authority_id"`
	View        uint64           `json:"view"`
	Height      uint64           `json:"height"`
	DigestA     string           `json:"digest_a"`
	DigestB     string           `json:"digest_b"`
}

// ComputeCommitHash returns the deterministic, view-independent domain-separated SHA-256 hex
// CommitHash for c. Replicas finalizing the exact same locked value across a view change
// derive the identical CommitHash, preserving hash-chain continuity.
func ComputeCommitHash(c EpochCommit) (string, error) {
	sum, err := computeCommitHashBytes(c)
	if err != nil {
		return "", err
	}
	return encodeDigestHex(sum), nil
}

func computeCommitHashBytes(c EpochCommit) ([sha256.Size]byte, error) {
	if err := validateCommitHeaderFields(c.ClusterID, c.QuorumMode, c.Height, c.PrevCommitHash, c.StateRoot, c.PayloadHash, c.TimestampUTC); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %v", ErrInvalidEpochCommit, err)
	}
	return hashDomainValueHeader(CommitDomain, c.ClusterID, c.QuorumMode, c.Height, c.PrevCommitHash, c.StateRoot, c.PayloadHash, c.TimestampUTC), nil
}

func appendJSONString(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			encoded, _ := json.Marshal(s)
			return append(dst, encoded...)
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	return append(dst, '"')
}

func appendTimestampJSON(dst []byte, ts time.Time) []byte {
	dst = append(dst, '"')
	dst = ts.UTC().AppendFormat(dst, time.RFC3339Nano)
	return append(dst, '"')
}

func encodeDigestHex(sum [sha256.Size]byte) string {
	var out [sha256.Size * 2]byte
	hex.Encode(out[:], sum[:])
	return string(out[:])
}

func digestHexEqual(sum [sha256.Size]byte, hexStr string) bool {
	var buf [sha256.Size * 2]byte
	hex.Encode(buf[:], sum[:])
	return string(buf[:]) == hexStr
}

func appendValueHeaderJSON(dst []byte, clusterID string, mode QuorumMode, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time) []byte {
	dst = append(dst, `{"cluster_id":`...)
	dst = appendJSONString(dst, clusterID)
	dst = append(dst, `,"quorum_mode":`...)
	dst = appendJSONString(dst, string(mode))
	dst = append(dst, `,"height":`...)
	dst = strconv.AppendUint(dst, height, 10)
	dst = append(dst, `,"prev_commit_hash":`...)
	dst = appendJSONString(dst, prevHash)
	dst = append(dst, `,"state_root":`...)
	dst = appendJSONString(dst, stateRoot)
	dst = append(dst, `,"payload_hash":`...)
	dst = appendJSONString(dst, payloadHash)
	dst = append(dst, `,"timestamp_utc":`...)
	dst = appendTimestampJSON(dst, ts)
	return append(dst, '}')
}

func hashValueHeader(clusterID string, mode QuorumMode, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time) [sha256.Size]byte {
	return hashDomainValueHeader(ValueDomain, clusterID, mode, height, prevHash, stateRoot, payloadHash, ts)
}

func hashDomainValueHeader(domain, clusterID string, mode QuorumMode, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time) [sha256.Size]byte {
	var stack [1024]byte
	buf := append(stack[:0], domain...)
	buf = appendValueHeaderJSON(buf, clusterID, mode, height, prevHash, stateRoot, payloadHash, ts)
	return sha256.Sum256(buf)
}

func appendQCHeaderJSON(dst []byte, clusterID string, mode QuorumMode, phase VotePhase, view, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time, justifyView uint64, justifyQCHash string) []byte {
	dst = append(dst, `{"cluster_id":`...)
	dst = appendJSONString(dst, clusterID)
	dst = append(dst, `,"quorum_mode":`...)
	dst = appendJSONString(dst, string(mode))
	dst = append(dst, `,"phase":`...)
	dst = appendJSONString(dst, string(phase))
	dst = append(dst, `,"view":`...)
	dst = strconv.AppendUint(dst, view, 10)
	dst = append(dst, `,"height":`...)
	dst = strconv.AppendUint(dst, height, 10)
	dst = append(dst, `,"prev_commit_hash":`...)
	dst = appendJSONString(dst, prevHash)
	dst = append(dst, `,"state_root":`...)
	dst = appendJSONString(dst, stateRoot)
	dst = append(dst, `,"payload_hash":`...)
	dst = appendJSONString(dst, payloadHash)
	dst = append(dst, `,"timestamp_utc":`...)
	dst = appendTimestampJSON(dst, ts)
	if justifyView != 0 {
		dst = append(dst, `,"justify_view":`...)
		dst = strconv.AppendUint(dst, justifyView, 10)
	}
	if justifyQCHash != "" {
		dst = append(dst, `,"justify_qc_hash":`...)
		dst = appendJSONString(dst, justifyQCHash)
	}
	return append(dst, '}')
}

func hashQCHeader(clusterID string, mode QuorumMode, phase VotePhase, view, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time, justifyView uint64, justifyQCHash string) [sha256.Size]byte {
	var stack [1024]byte
	buf := append(stack[:0], QCDomain...)
	buf = appendQCHeaderJSON(buf, clusterID, mode, phase, view, height, prevHash, stateRoot, payloadHash, ts, justifyView, justifyQCHash)
	return sha256.Sum256(buf)
}

func appendVoteTranscriptPrefixJSON(dst []byte, clusterID string, mode QuorumMode, phase VotePhase, view, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time, justifyView uint64, justifyQCHash string) []byte {
	dst = appendQCHeaderJSON(dst, clusterID, mode, phase, view, height, prevHash, stateRoot, payloadHash, ts, justifyView, justifyQCHash)
	return dst[:len(dst)-1] // strip trailing '}' so caller can append `,"voter_id":...}`
}

func appendProposalTranscriptJSON(dst []byte, p Proposal, jView uint64, jHash string) []byte {
	dst = append(dst, `{"cluster_id":`...)
	dst = appendJSONString(dst, p.ClusterID)
	dst = append(dst, `,"quorum_mode":`...)
	dst = appendJSONString(dst, string(p.QuorumMode))
	dst = append(dst, `,"view":`...)
	dst = strconv.AppendUint(dst, p.View, 10)
	dst = append(dst, `,"height":`...)
	dst = strconv.AppendUint(dst, p.Height, 10)
	dst = append(dst, `,"prev_commit_hash":`...)
	dst = appendJSONString(dst, p.PrevCommitHash)
	dst = append(dst, `,"state_root":`...)
	dst = appendJSONString(dst, p.StateRoot)
	dst = append(dst, `,"payload_hash":`...)
	dst = appendJSONString(dst, p.PayloadHash)
	dst = append(dst, `,"timestamp_utc":`...)
	dst = appendTimestampJSON(dst, p.TimestampUTC)
	if jView != 0 {
		dst = append(dst, `,"justify_view":`...)
		dst = strconv.AppendUint(dst, jView, 10)
	}
	if jHash != "" {
		dst = append(dst, `,"justify_qc_hash":`...)
		dst = appendJSONString(dst, jHash)
	}
	dst = append(dst, `,"proposer_id":`...)
	dst = appendJSONString(dst, p.ProposerID)
	return append(dst, '}')
}

func appendViewChangeTranscriptJSON(dst []byte, v ViewChangeVote, lView uint64, lHash string) []byte {
	dst = append(dst, `{"cluster_id":`...)
	dst = appendJSONString(dst, v.ClusterID)
	dst = append(dst, `,"quorum_mode":`...)
	dst = appendJSONString(dst, string(v.QuorumMode))
	dst = append(dst, `,"new_view":`...)
	dst = strconv.AppendUint(dst, v.NewView, 10)
	dst = append(dst, `,"committed_height":`...)
	dst = strconv.AppendUint(dst, v.CommittedHeight, 10)
	dst = append(dst, `,"head_commit_hash":`...)
	dst = appendJSONString(dst, v.HeadCommitHash)
	if lView != 0 {
		dst = append(dst, `,"locked_qc_view":`...)
		dst = strconv.AppendUint(dst, lView, 10)
	}
	if lHash != "" {
		dst = append(dst, `,"locked_qc_hash":`...)
		dst = appendJSONString(dst, lHash)
	}
	dst = append(dst, `,"voter_id":`...)
	dst = appendJSONString(dst, v.VoterID)
	return append(dst, '}')
}

func hashEquivocationPayload(kind EquivocationKind, clusterID, authorityID string, view, height uint64, digestA, digestB string) [sha256.Size]byte {
	var stack [1024]byte
	buf := append(stack[:0], EquivocationDomain...)
	buf = append(buf, `{"kind":`...)
	buf = appendJSONString(buf, string(kind))
	buf = append(buf, `,"cluster_id":`...)
	buf = appendJSONString(buf, clusterID)
	buf = append(buf, `,"authority_id":`...)
	buf = appendJSONString(buf, authorityID)
	buf = append(buf, `,"view":`...)
	buf = strconv.AppendUint(buf, view, 10)
	buf = append(buf, `,"height":`...)
	buf = strconv.AppendUint(buf, height, 10)
	buf = append(buf, `,"digest_a":`...)
	buf = appendJSONString(buf, digestA)
	buf = append(buf, `,"digest_b":`...)
	buf = appendJSONString(buf, digestB)
	buf = append(buf, '}')
	return sha256.Sum256(buf)
}

func justifyFieldsFromQC(qc *QuorumCertificate) (uint64, string, error) {
	if qc == nil {
		return 0, "", nil
	}
	if qc.Phase != PhasePrepare {
		return 0, "", fmt.Errorf("justify QC phase must be %q", PhasePrepare)
	}
	h, err := qc.Hash()
	if err != nil {
		return 0, "", err
	}
	return qc.View, h, nil
}

func fillProposalSigningMsg(p Proposal, dst *[len(ProposalDomain) + sha256.Size]byte) error {
	if err := validateProposalHeader(p); err != nil {
		return err
	}
	jView, jHash, err := justifyFieldsFromQC(p.JustifyQC)
	if err != nil {
		return fmt.Errorf("%w: justify_qc: %v", ErrInvalidProposal, err)
	}
	var stack [1024]byte
	buf := append(stack[:0], ProposalDomain...)
	buf = appendProposalTranscriptJSON(buf, p, jView, jHash)
	digest := sha256.Sum256(buf)
	copy(dst[:len(ProposalDomain)], ProposalDomain)
	copy(dst[len(ProposalDomain):], digest[:])
	return nil
}

func proposalSigningBytes(p Proposal) ([]byte, error) {
	var msg [len(ProposalDomain) + sha256.Size]byte
	if err := fillProposalSigningMsg(p, &msg); err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg[:])
	return out, nil
}

func fillVoteSigningMsgValidated(v Vote, dst *[len(VoteDomain) + sha256.Size]byte) {
	var stack [1024]byte
	buf := append(stack[:0], VoteDomain...)
	buf = appendVoteTranscriptPrefixJSON(buf, v.ClusterID, v.QuorumMode, v.Phase, v.View, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC, v.JustifyView, v.JustifyQCHash)
	buf = append(buf, `,"voter_id":`...)
	buf = appendJSONString(buf, v.VoterID)
	buf = append(buf, '}')
	digest := sha256.Sum256(buf)
	copy(dst[:len(VoteDomain)], VoteDomain)
	copy(dst[len(VoteDomain):], digest[:])
}

func fillVoteSigningMsg(v Vote, dst *[len(VoteDomain) + sha256.Size]byte) error {
	if err := validateVoteHeader(v); err != nil {
		return err
	}
	fillVoteSigningMsgValidated(v, dst)
	return nil
}

func voteSigningBytes(v Vote) ([]byte, error) {
	var msg [len(VoteDomain) + sha256.Size]byte
	if err := fillVoteSigningMsg(v, &msg); err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg[:])
	return out, nil
}

func fillViewChangeSigningMsg(v ViewChangeVote, dst *[len(ViewChangeDomain) + sha256.Size]byte) error {
	if err := validateViewChangeHeader(v); err != nil {
		return err
	}
	lView, lHash, err := justifyFieldsFromQC(v.LockedQC)
	if err != nil {
		return fmt.Errorf("%w: locked_qc: %v", ErrInvalidViewChange, err)
	}
	var stack [1024]byte
	buf := append(stack[:0], ViewChangeDomain...)
	buf = appendViewChangeTranscriptJSON(buf, v, lView, lHash)
	digest := sha256.Sum256(buf)
	copy(dst[:len(ViewChangeDomain)], ViewChangeDomain)
	copy(dst[len(ViewChangeDomain):], digest[:])
	return nil
}

func viewChangeSigningBytes(v ViewChangeVote) ([]byte, error) {
	var msg [len(ViewChangeDomain) + sha256.Size]byte
	if err := fillViewChangeSigningMsg(v, &msg); err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg[:])
	return out, nil
}

// SignProposal validates p, normalizes its UTC timestamp, and signs its domain-separated
// SHA-256 transcript using priv.
func SignProposal(priv ed25519.PrivateKey, p Proposal) (Proposal, error) {
	if err := validateEd25519PrivKey(priv); err != nil {
		return Proposal{}, err
	}
	out := p.Clone()
	out.TimestampUTC = out.TimestampUTC.UTC().Truncate(0)
	var msg [len(ProposalDomain) + sha256.Size]byte
	if err := fillProposalSigningMsg(out, &msg); err != nil {
		return Proposal{}, err
	}
	out.Signature = ed25519.Sign(priv, msg[:])
	return out, nil
}

func signVoteOwned(priv ed25519.PrivateKey, out Vote) (Vote, error) {
	out.TimestampUTC = out.TimestampUTC.UTC().Truncate(0)
	if out.JustifyQC != nil && out.JustifyView == 0 && out.JustifyQCHash == "" {
		jHash, err := out.JustifyQC.Hash()
		if err != nil {
			return Vote{}, fmt.Errorf("%w: justify_qc: %v", ErrInvalidVote, err)
		}
		out.JustifyView = out.JustifyQC.View
		out.JustifyQCHash = jHash
	}
	if err := validateVoteJustifyPresence(out); err != nil {
		return Vote{}, err
	}
	var msg [len(VoteDomain) + sha256.Size]byte
	if err := fillVoteSigningMsg(out, &msg); err != nil {
		return Vote{}, err
	}
	out.Signature = ed25519.Sign(priv, msg[:])
	return out, nil
}

// SignVote validates v, normalizes its UTC timestamp, binds JustifyView/JustifyQCHash
// from v.JustifyQC when provided, and signs its domain-separated SHA-256 transcript using priv.
func SignVote(priv ed25519.PrivateKey, v Vote) (Vote, error) {
	if err := validateEd25519PrivKey(priv); err != nil {
		return Vote{}, err
	}
	return signVoteOwned(priv, v.Clone())
}

// NewVoteFromProposal builds and signs a PhasePrepare Vote for voterID matching proposal p,
// preserving p.JustifyQC (when present) so offline verifiers recursively authenticate it.
// For production authorities enforcing cross-view lock safety, prefer AuthoritySigner.VotePrepare.
func NewVoteFromProposal(voterID string, priv ed25519.PrivateKey, p Proposal) (Vote, error) {
	if err := validateEd25519PrivKey(priv); err != nil {
		return Vote{}, err
	}
	if err := validateProposalHeader(p); err != nil {
		return Vote{}, err
	}
	jView, jHash, err := justifyFieldsFromQC(p.JustifyQC)
	if err != nil {
		return Vote{}, fmt.Errorf("%w: justify_qc: %v", ErrInvalidProposal, err)
	}
	var justifyCopy *QuorumCertificate
	if p.JustifyQC != nil {
		qc := p.JustifyQC.Clone()
		justifyCopy = &qc
	}
	return signVoteOwned(priv, Vote{
		ClusterID:      p.ClusterID,
		QuorumMode:     p.QuorumMode,
		Phase:          PhasePrepare,
		View:           p.View,
		Height:         p.Height,
		PrevCommitHash: p.PrevCommitHash,
		StateRoot:      p.StateRoot,
		PayloadHash:    p.PayloadHash,
		TimestampUTC:   p.TimestampUTC.UTC().Truncate(0),
		JustifyView:    jView,
		JustifyQCHash:  jHash,
		JustifyQC:      justifyCopy,
		VoterID:        voterID,
	})
}

// NewCommitVoteFromPrepareQC builds and signs a PhaseCommit Vote bound to and carrying prepareQC.
// For production authorities enforcing cross-view lock safety, prefer AuthoritySigner.VoteCommit.
func NewCommitVoteFromPrepareQC(voterID string, priv ed25519.PrivateKey, prepareQC QuorumCertificate) (Vote, error) {
	if err := validateEd25519PrivKey(priv); err != nil {
		return Vote{}, err
	}
	if prepareQC.Phase != PhasePrepare {
		return Vote{}, fmt.Errorf("%w: expected prepare QC phase %q", ErrInvalidQuorumCert, PhasePrepare)
	}
	prepCopy := prepareQC.Clone()
	prepHash, err := prepCopy.Hash()
	if err != nil {
		return Vote{}, err
	}
	return signVoteOwned(priv, Vote{
		ClusterID:      prepCopy.ClusterID,
		QuorumMode:     prepCopy.QuorumMode,
		Phase:          PhaseCommit,
		View:           prepCopy.View,
		Height:         prepCopy.Height,
		PrevCommitHash: prepCopy.PrevCommitHash,
		StateRoot:      prepCopy.StateRoot,
		PayloadHash:    prepCopy.PayloadHash,
		TimestampUTC:   prepCopy.TimestampUTC.UTC().Truncate(0),
		JustifyView:    prepCopy.View,
		JustifyQCHash:  prepHash,
		JustifyQC:      &prepCopy,
		VoterID:        voterID,
	})
}

// SignViewChangeVote validates and signs a ViewChangeVote (including any attached LockedQC) with priv.
func SignViewChangeVote(priv ed25519.PrivateKey, v ViewChangeVote) (ViewChangeVote, error) {
	if err := validateEd25519PrivKey(priv); err != nil {
		return ViewChangeVote{}, err
	}
	out := v.Clone()
	var msg [len(ViewChangeDomain) + sha256.Size]byte
	if err := fillViewChangeSigningMsg(out, &msg); err != nil {
		return ViewChangeVote{}, err
	}
	out.Signature = ed25519.Sign(priv, msg[:])
	return out, nil
}

// VerifyProposalSignature verifies p's structure, any embedded JustifyQC, membership of
// ProposerID in set, and Ed25519 signature over ProposalDomain.
func VerifyProposalSignature(set AuthoritySet, p Proposal) error {
	if err := set.Validate(); err != nil {
		return err
	}
	var msg [len(ProposalDomain) + sha256.Size]byte
	if err := fillProposalSigningMsg(p, &msg); err != nil {
		return err
	}
	if p.JustifyQC != nil {
		if err := verifyProposalJustifyQC(set, p, *p.JustifyQC); err != nil {
			return err
		}
	}
	member, ok := set.memberByID(p.ProposerID)
	if !ok {
		return fmt.Errorf("%w: proposer %q", ErrUnknownAuthority, p.ProposerID)
	}
	if len(p.Signature) != ed25519.SignatureSize || !ed25519.Verify(member.PubKey, msg[:], p.Signature) {
		return fmt.Errorf("%w: proposal by %q", ErrInvalidSignature, p.ProposerID)
	}
	return nil
}

func verifyProposalJustifyQC(set AuthoritySet, p Proposal, qc QuorumCertificate) error {
	if err := VerifyQuorumCertificate(set, qc); err != nil {
		return fmt.Errorf("%w: invalid justify_qc: %v", ErrInvalidProposal, err)
	}
	if qc.Phase != PhasePrepare {
		return fmt.Errorf("%w: justify_qc must be %q", ErrInvalidProposal, PhasePrepare)
	}
	if qc.ClusterID != p.ClusterID || qc.QuorumMode != p.QuorumMode || qc.Height != p.Height {
		return fmt.Errorf("%w: justify_qc metadata mismatch", ErrInvalidProposal)
	}
	if qc.View >= p.View {
		return fmt.Errorf("%w: justify_qc view %d must be < proposal view %d", ErrInvalidProposal, qc.View, p.View)
	}
	pVal, err := p.valueDigestBytes()
	if err != nil {
		return err
	}
	qVal, err := qc.valueDigestBytes()
	if err != nil {
		return err
	}
	if pVal != qVal {
		return fmt.Errorf("%w: proposal value does not match justify_qc value", ErrSafetyLockViolation)
	}
	return nil
}

// VerifyProposal verifies p's signature, any JustifyQC, and enforces that ProposerID is
// the canonical deterministic leader for p.View.
func VerifyProposal(set AuthoritySet, p Proposal) error {
	if err := VerifyProposalSignature(set, p); err != nil {
		return err
	}
	leaderID, err := set.leaderIDForView(p.View)
	if err != nil {
		return err
	}
	if p.ProposerID != leaderID {
		return fmt.Errorf("%w: got %q, expected %q for view %d", ErrNotLeader, p.ProposerID, leaderID, p.View)
	}
	return nil
}

// VerifyVote verifies v's structure, recursively verifies any JustifyQC (rejecting any
// unauthenticated self-attested JustifyView/JustifyQCHash), verifies membership of VoterID
// in set, and verifies the Ed25519 signature over VoteDomain.
func VerifyVote(set AuthoritySet, v Vote) error {
	if err := set.Validate(); err != nil {
		return err
	}
	return verifyVoteAfterSetValidated(set, v, nil)
}

func verifyVoteAfterSetValidated(set AuthoritySet, v Vote, verifiedJustify *QuorumCertificate) error {
	var msg [len(VoteDomain) + sha256.Size]byte
	if err := fillVoteSigningMsg(v, &msg); err != nil {
		return err
	}
	valDigest := hashValueHeader(v.ClusterID, v.QuorumMode, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC)
	if verifiedJustify != nil && v.JustifyQC != nil && qcPtrEqual(v.JustifyQC, verifiedJustify) {
		// Structure, link, and recursive signatures of verifiedJustify already validated against set.
		if err := verifyJustifyQCLinkHeaderOnly(v.Phase, v.ClusterID, v.QuorumMode, v.View, v.Height, valDigest, v.JustifyView, v.JustifyQCHash, v.JustifyQC, 0); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidVote, err)
		}
	} else {
		if err := verifyJustifyQCLink(set, v.Phase, v.ClusterID, v.QuorumMode, v.View, v.Height, valDigest, v.JustifyView, v.JustifyQCHash, v.JustifyQC, 0); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidVote, err)
		}
	}
	member, ok := set.memberByID(v.VoterID)
	if !ok {
		return fmt.Errorf("%w: voter %q", ErrUnknownAuthority, v.VoterID)
	}
	if len(v.Signature) != ed25519.SignatureSize || !ed25519.Verify(member.PubKey, msg[:], v.Signature) {
		return fmt.Errorf("%w: vote by %q", ErrInvalidSignature, v.VoterID)
	}
	return nil
}

func qcPtrEqual(a, b *QuorumCertificate) bool {
	return qcPtrEqualDepth(a, b, 0)
}

func qcPtrEqualDepth(a, b *QuorumCertificate, depth int) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil || depth > MaxJustifyChainDepth+1 {
		return false
	}
	if a.ClusterID != b.ClusterID ||
		a.QuorumMode != b.QuorumMode ||
		a.Phase != b.Phase ||
		a.View != b.View ||
		a.Height != b.Height ||
		a.PrevCommitHash != b.PrevCommitHash ||
		a.StateRoot != b.StateRoot ||
		a.PayloadHash != b.PayloadHash ||
		!a.TimestampUTC.Equal(b.TimestampUTC) ||
		a.JustifyView != b.JustifyView ||
		a.JustifyQCHash != b.JustifyQCHash ||
		len(a.Signatures) != len(b.Signatures) {
		return false
	}
	for i := range a.Signatures {
		if a.Signatures[i].AuthorityID != b.Signatures[i].AuthorityID || !bytes.Equal(a.Signatures[i].Signature, b.Signatures[i].Signature) {
			return false
		}
	}
	return qcPtrEqualDepth(a.JustifyQC, b.JustifyQC, depth+1)
}

func verifyJustifyQCLinkHeaderOnly(
	phase VotePhase,
	clusterID string,
	mode QuorumMode,
	view, height uint64,
	valDigest [sha256.Size]byte,
	justifyView uint64,
	justifyQCHash string,
	justifyQC *QuorumCertificate,
	depth int,
) error {
	if depth > MaxJustifyChainDepth {
		return fmt.Errorf("%w: justify_qc chain exceeds max depth %d", ErrInvalidQuorumCert, MaxJustifyChainDepth)
	}
	switch phase {
	case PhasePrepare:
		if justifyQC == nil {
			if justifyView != 0 || justifyQCHash != "" {
				return fmt.Errorf("%w: unauthenticated justify_view/justify_qc_hash without justify_qc", ErrInvalidQuorumCert)
			}
			return nil
		}
		if justifyQC.Phase != PhasePrepare {
			return fmt.Errorf("%w: prepare justify_qc phase must be %q", ErrInvalidQuorumCert, PhasePrepare)
		}
		if justifyQC.ClusterID != clusterID || justifyQC.QuorumMode != mode || justifyQC.Height != height {
			return fmt.Errorf("%w: justify_qc metadata mismatch", ErrInvalidQuorumCert)
		}
		if justifyQC.View >= view {
			return fmt.Errorf("%w: prepare justify_qc view %d must be < view %d", ErrInvalidQuorumCert, justifyQC.View, view)
		}
		jVal, err := justifyQC.valueDigestBytes()
		if err != nil {
			return err
		}
		if jVal != valDigest {
			return fmt.Errorf("%w: justify_qc value does not match target value", ErrSafetyLockViolation)
		}
		jHash, err := justifyQC.hashBytes()
		if err != nil {
			return err
		}
		if justifyView != justifyQC.View || !digestHexEqual(jHash, justifyQCHash) {
			return fmt.Errorf("%w: justify_view/justify_qc_hash does not match justify_qc", ErrInvalidQuorumCert)
		}
		return nil
	case PhaseCommit:
		if justifyQC == nil {
			return fmt.Errorf("%w: commit phase requires verified prepare justify_qc", ErrInvalidQuorumCert)
		}
		if justifyQC.Phase != PhasePrepare {
			return fmt.Errorf("%w: commit justify_qc phase must be %q", ErrInvalidQuorumCert, PhasePrepare)
		}
		if justifyQC.ClusterID != clusterID || justifyQC.QuorumMode != mode || justifyQC.Height != height || justifyQC.View != view {
			return fmt.Errorf("%w: commit justify_qc metadata/view mismatch", ErrInvalidQuorumCert)
		}
		jVal, err := justifyQC.valueDigestBytes()
		if err != nil {
			return err
		}
		if jVal != valDigest {
			return fmt.Errorf("%w: commit justify_qc value mismatch", ErrSafetyLockViolation)
		}
		jHash, err := justifyQC.hashBytes()
		if err != nil {
			return err
		}
		if justifyView != justifyQC.View || !digestHexEqual(jHash, justifyQCHash) {
			return fmt.Errorf("%w: commit justify_view/justify_qc_hash does not match justify_qc", ErrInvalidQuorumCert)
		}
		return nil
	default:
		return ErrInvalidPhase
	}
}

func verifyJustifyQCLink(
	set AuthoritySet,
	phase VotePhase,
	clusterID string,
	mode QuorumMode,
	view, height uint64,
	valDigest [sha256.Size]byte,
	justifyView uint64,
	justifyQCHash string,
	justifyQC *QuorumCertificate,
	depth int,
) error {
	if err := verifyJustifyQCLinkHeaderOnly(phase, clusterID, mode, view, height, valDigest, justifyView, justifyQCHash, justifyQC, depth); err != nil {
		return err
	}
	if justifyQC == nil {
		return nil
	}
	return verifyQuorumCertificateDepth(set, *justifyQC, depth+1)
}

// VerifyViewChangeVote verifies v's structure, any embedded LockedQC, membership of VoterID
// in set, and Ed25519 signature over ViewChangeDomain.
func VerifyViewChangeVote(set AuthoritySet, v ViewChangeVote) error {
	if err := set.Validate(); err != nil {
		return err
	}
	var msg [len(ViewChangeDomain) + sha256.Size]byte
	if err := fillViewChangeSigningMsg(v, &msg); err != nil {
		return err
	}
	if v.LockedQC != nil {
		if err := verifyQuorumCertificateDepth(set, *v.LockedQC, 0); err != nil {
			return fmt.Errorf("%w: invalid locked_qc: %v", ErrInvalidViewChange, err)
		}
		if v.LockedQC.Phase != PhasePrepare {
			return fmt.Errorf("%w: locked_qc phase must be %q", ErrInvalidViewChange, PhasePrepare)
		}
		if v.LockedQC.ClusterID != v.ClusterID || v.LockedQC.QuorumMode != v.QuorumMode ||
			v.LockedQC.Height != v.CommittedHeight+1 || v.LockedQC.PrevCommitHash != v.HeadCommitHash {
			return fmt.Errorf("%w: locked_qc does not extend committed head", ErrInvalidViewChange)
		}
		if v.LockedQC.View >= v.NewView {
			return fmt.Errorf("%w: locked_qc view %d must be < new_view %d", ErrInvalidViewChange, v.LockedQC.View, v.NewView)
		}
	}
	member, ok := set.memberByID(v.VoterID)
	if !ok {
		return fmt.Errorf("%w: voter %q", ErrUnknownAuthority, v.VoterID)
	}
	if len(v.Signature) != ed25519.SignatureSize || !ed25519.Verify(member.PubKey, msg[:], v.Signature) {
		return fmt.Errorf("%w: view-change vote by %q", ErrInvalidSignature, v.VoterID)
	}
	return nil
}

// BuildQuorumCertificate verifies votes against set, enforces unique signers and matching
// phase/view/value/justification targets, checks the quorum threshold, and returns a
// canonically sorted QuorumCertificate.
func BuildQuorumCertificate(set AuthoritySet, votes []Vote) (QuorumCertificate, error) {
	if err := set.Validate(); err != nil {
		return QuorumCertificate{}, err
	}
	if len(votes) == 0 {
		return QuorumCertificate{}, ErrInsufficientQuorum
	}
	first := votes[0]
	firstTarget, err := first.targetDigestBytes()
	if err != nil {
		return QuorumCertificate{}, err
	}
	quorum, err := QuorumSizeFor(len(set.Members), first.QuorumMode)
	if err != nil {
		return QuorumCertificate{}, err
	}
	seen := make(map[string]struct{}, len(votes))
	sigs := make([]AuthoritySignature, 0, len(votes))
	var verifiedJustify *QuorumCertificate
	for i, v := range votes {
		if i == 0 {
			if err := verifyVoteAfterSetValidated(set, v, nil); err != nil {
				return QuorumCertificate{}, err
			}
			verifiedJustify = v.JustifyQC
		} else {
			if err := verifyVoteAfterSetValidated(set, v, verifiedJustify); err != nil {
				return QuorumCertificate{}, err
			}
		}
		target := hashQCHeader(v.ClusterID, v.QuorumMode, v.Phase, v.View, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC, v.JustifyView, v.JustifyQCHash)
		if target != firstTarget {
			return QuorumCertificate{}, fmt.Errorf("%w: votes disagree on target digest", ErrProposalMismatch)
		}
		if _, dup := seen[v.VoterID]; dup {
			return QuorumCertificate{}, fmt.Errorf("%w: %q", ErrDuplicateSigner, v.VoterID)
		}
		seen[v.VoterID] = struct{}{}
		sigs = append(sigs, AuthoritySignature{
			AuthorityID: v.VoterID,
			Signature:   slices.Clone(v.Signature),
		})
	}
	slices.SortFunc(sigs, func(a, b AuthoritySignature) int {
		return cmp.Compare(a.AuthorityID, b.AuthorityID)
	})
	if len(sigs) < quorum {
		return QuorumCertificate{}, fmt.Errorf("%w: got %d, need %d (%s)", ErrInsufficientQuorum, len(sigs), quorum, first.QuorumMode)
	}
	var justifyCopy *QuorumCertificate
	if first.JustifyQC != nil {
		jqc := first.JustifyQC.Clone()
		justifyCopy = &jqc
	}
	qc := QuorumCertificate{
		ClusterID:      first.ClusterID,
		QuorumMode:     first.QuorumMode,
		Phase:          first.Phase,
		View:           first.View,
		Height:         first.Height,
		PrevCommitHash: first.PrevCommitHash,
		StateRoot:      first.StateRoot,
		PayloadHash:    first.PayloadHash,
		TimestampUTC:   first.TimestampUTC.UTC().Truncate(0),
		JustifyView:    first.JustifyView,
		JustifyQCHash:  first.JustifyQCHash,
		JustifyQC:      justifyCopy,
		Signatures:     sigs,
	}
	if err := validateQCHeader(qc); err != nil {
		return QuorumCertificate{}, err
	}
	return qc, nil
}

// VerifyQuorumCertificate performs pure offline verification of qc against set, including
// recursive verification of any JustifyQC chain (rejecting unauthenticated JustifyView/JustifyQCHash).
// Every signature is checked (no trailing unverified signatures), signers must be
// unique, strictly sorted by AuthorityID, members of set, and at least set.QuorumSize(qc.QuorumMode).
func VerifyQuorumCertificate(set AuthoritySet, qc QuorumCertificate) error {
	if err := set.Validate(); err != nil {
		return err
	}
	return verifyQuorumCertificateDepth(set, qc, 0)
}

func verifyQuorumCertificateDepth(set AuthoritySet, qc QuorumCertificate, depth int) error {
	if depth > MaxJustifyChainDepth {
		return fmt.Errorf("%w: justify_qc chain exceeds max depth %d", ErrInvalidQuorumCert, MaxJustifyChainDepth)
	}
	if err := validateQCHeader(qc); err != nil {
		return err
	}
	valDigest := hashValueHeader(qc.ClusterID, qc.QuorumMode, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC)
	if err := verifyJustifyQCLink(set, qc.Phase, qc.ClusterID, qc.QuorumMode, qc.View, qc.Height, valDigest, qc.JustifyView, qc.JustifyQCHash, qc.JustifyQC, depth); err != nil {
		return err
	}
	return verifyQCSignaturesValidatedSet(set, qc)
}

func verifyQCSignaturesOnly(set AuthoritySet, qc QuorumCertificate) error {
	if err := set.Validate(); err != nil {
		return err
	}
	return verifyQCSignaturesValidatedSet(set, qc)
}

func verifyQCSignaturesValidatedSet(set AuthoritySet, qc QuorumCertificate) error {
	quorum, err := QuorumSizeFor(len(set.Members), qc.QuorumMode)
	if err != nil {
		return err
	}
	var seen map[string]struct{}
	if len(qc.Signatures) > 16 {
		seen = make(map[string]struct{}, len(qc.Signatures))
	}
	unsortedIdx := -1
	for i := range qc.Signatures {
		id := qc.Signatures[i].AuthorityID
		if err := validateAuthorityID(id); err != nil {
			return fmt.Errorf("%w: %v", ErrUnknownAuthority, err)
		}
		if seen != nil {
			if _, dup := seen[id]; dup {
				return fmt.Errorf("%w: %q", ErrDuplicateSigner, id)
			}
			seen[id] = struct{}{}
		} else {
			for j := 0; j < i; j++ {
				if qc.Signatures[j].AuthorityID == id {
					return fmt.Errorf("%w: %q", ErrDuplicateSigner, id)
				}
			}
		}
		if i > 0 && unsortedIdx < 0 && id < qc.Signatures[i-1].AuthorityID {
			unsortedIdx = i
		}
	}
	if unsortedIdx > 0 {
		return fmt.Errorf("%w: %q before %q", ErrUnsortedSigners, qc.Signatures[unsortedIdx-1].AuthorityID, qc.Signatures[unsortedIdx].AuthorityID)
	}

	var stack [1024]byte
	prefix := append(stack[:0], VoteDomain...)
	prefix = appendVoteTranscriptPrefixJSON(prefix, qc.ClusterID, qc.QuorumMode, qc.Phase, qc.View, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC, qc.JustifyView, qc.JustifyQCHash)
	prefixLen := len(prefix)

	var msg [len(VoteDomain) + sha256.Size]byte
	copy(msg[:len(VoteDomain)], VoteDomain)

	for _, sig := range qc.Signatures {
		member, ok := set.memberByID(sig.AuthorityID)
		if !ok {
			return fmt.Errorf("%w: %q", ErrUnknownAuthority, sig.AuthorityID)
		}
		buf := append(prefix[:prefixLen], `,"voter_id":`...)
		buf = appendJSONString(buf, sig.AuthorityID)
		buf = append(buf, '}')
		digest := sha256.Sum256(buf)
		copy(msg[len(VoteDomain):], digest[:])
		if len(sig.Signature) != ed25519.SignatureSize || !ed25519.Verify(member.PubKey, msg[:], sig.Signature) {
			return fmt.Errorf("%w: authority %q", ErrInvalidSignature, sig.AuthorityID)
		}
	}
	if len(qc.Signatures) < quorum {
		return fmt.Errorf("%w: got %d, need %d (%s)", ErrInsufficientQuorum, len(qc.Signatures), quorum, qc.QuorumMode)
	}
	return nil
}

// VerifyEpochCommit performs pure offline verification of a two-phase EpochCommit against set:
//  1. CommitHash matches ComputeCommitHash(commit).
//  2. PrepareQC passes recursive VerifyQuorumCertificate (including any JustifyQC chain)
//     with PhasePrepare and matches commit's view/value.
//  3. Commit Signatures pass VerifyQuorumCertificate with PhaseCommit bound to PrepareQC.Hash().
func VerifyEpochCommit(set AuthoritySet, commit EpochCommit) error {
	if err := set.Validate(); err != nil {
		return err
	}
	wantHash, err := computeCommitHashBytes(commit)
	if err != nil {
		return err
	}
	if !validHexHash(commit.CommitHash) || !digestHexEqual(wantHash, commit.CommitHash) {
		return fmt.Errorf("%w: commit hash mismatch", ErrInvalidEpochCommit)
	}
	if commit.PrepareQC.Phase != PhasePrepare {
		return fmt.Errorf("%w: missing or invalid prepare_qc phase %q", ErrInvalidEpochCommit, string(commit.PrepareQC.Phase))
	}
	if err := verifyQuorumCertificateDepth(set, commit.PrepareQC, 0); err != nil {
		return fmt.Errorf("%w: prepare_qc: %w", ErrInvalidEpochCommit, err)
	}
	prepVal, err := commit.PrepareQC.valueDigestBytes()
	if err != nil {
		return err
	}
	commitVal, err := commit.valueDigestBytes()
	if err != nil {
		return err
	}
	if prepVal != commitVal || commit.PrepareQC.View != commit.View {
		return fmt.Errorf("%w: prepare_qc does not match commit view/value", ErrInvalidEpochCommit)
	}
	prepHash, err := commit.PrepareQC.Hash()
	if err != nil {
		return err
	}
	commitQCView := QuorumCertificate{
		ClusterID:      commit.ClusterID,
		QuorumMode:     commit.QuorumMode,
		Phase:          PhaseCommit,
		View:           commit.View,
		Height:         commit.Height,
		PrevCommitHash: commit.PrevCommitHash,
		StateRoot:      commit.StateRoot,
		PayloadHash:    commit.PayloadHash,
		TimestampUTC:   normalizeTimeIfUTC(commit.TimestampUTC),
		JustifyView:    commit.View,
		JustifyQCHash:  prepHash,
		Signatures:     commit.Signatures,
	}
	if err := validateQCHeader(commitQCView); err != nil {
		return err
	}
	return verifyQCSignaturesValidatedSet(set, commitQCView)
}

// VerifyEpochChain performs pure offline verification of a full genesis-anchored
// EpochCommit chain (starting at height 1 with GenesisPrevCommitHash).
func VerifyEpochChain(set AuthoritySet, commits []EpochCommit) error {
	return VerifyEpochSubchain(set, GenesisPrevCommitHash, 1, commits)
}

// VerifyEpochSubchain verifies a contiguous hash-chained EpochCommit slice starting
// at startHeight with expected PrevCommitHash anchorPrevHash.
func VerifyEpochSubchain(set AuthoritySet, anchorPrevHash string, startHeight uint64, commits []EpochCommit) error {
	if err := set.Validate(); err != nil {
		return err
	}
	if startHeight == 0 || !validHexHash(anchorPrevHash) {
		return fmt.Errorf("%w: invalid anchor height=%d", ErrBrokenEpochChain, startHeight)
	}
	if startHeight == 1 && anchorPrevHash != GenesisPrevCommitHash {
		return fmt.Errorf("%w: height 1 anchor must be genesis prev commit hash", ErrBrokenEpochChain)
	}
	if startHeight > 1 && anchorPrevHash == GenesisPrevCommitHash {
		return fmt.Errorf("%w: height %d anchor cannot be genesis prev commit hash", ErrBrokenEpochChain, startHeight)
	}
	if len(commits) == 0 {
		return ErrEmptyEpochChain
	}
	first := commits[0]
	if err := VerifyEpochCommit(set, first); err != nil {
		return err
	}
	if first.Height != startHeight || first.PrevCommitHash != anchorPrevHash {
		return fmt.Errorf("%w: expected start height=%d prev=%s, got height=%d prev=%s",
			ErrBrokenEpochChain, startHeight, anchorPrevHash, first.Height, first.PrevCommitHash)
	}
	for i := 1; i < len(commits); i++ {
		prev := commits[i-1]
		curr := commits[i]
		if err := VerifyEpochCommit(set, curr); err != nil {
			return err
		}
		if curr.ClusterID != prev.ClusterID {
			return fmt.Errorf("%w: cluster ID changed at height %d", ErrBrokenEpochChain, curr.Height)
		}
		if curr.QuorumMode != prev.QuorumMode {
			return fmt.Errorf("%w: quorum mode changed at height %d", ErrBrokenEpochChain, curr.Height)
		}
		if curr.Height != prev.Height+1 {
			return fmt.Errorf("%w: non-contiguous height %d after %d", ErrBrokenEpochChain, curr.Height, prev.Height)
		}
		if curr.View < prev.View {
			return fmt.Errorf("%w: view regressed from %d to %d at height %d", ErrBrokenEpochChain, prev.View, curr.View, curr.Height)
		}
		if curr.PrevCommitHash != prev.CommitHash {
			return fmt.Errorf("%w: prev_commit_hash mismatch at height %d", ErrBrokenEpochChain, curr.Height)
		}
	}
	return nil
}

// DetectConflictingCommits verifies two EpochCommits at the same (ClusterID, Height) with
// distinct values and extracts all offline-verifiable EquivocationEvidence slashing proofs
// (same-view double-votes or cross-view lock violations) from their quorum signatures.
func DetectConflictingCommits(set AuthoritySet, a, b EpochCommit) ([]EquivocationEvidence, error) {
	if err := VerifyEpochCommit(set, a); err != nil {
		return nil, err
	}
	if err := VerifyEpochCommit(set, b); err != nil {
		return nil, err
	}
	if a.ClusterID != b.ClusterID || a.Height != b.Height {
		return nil, fmt.Errorf("%w: commits do not share (cluster_id, height)", ErrInvalidEquivocation)
	}
	valA, err := a.ValueDigest()
	if err != nil {
		return nil, err
	}
	valB, err := b.ValueDigest()
	if err != nil {
		return nil, err
	}
	if valA == valB {
		return nil, fmt.Errorf("%w: commits agree on the same value", ErrInvalidEquivocation)
	}
	det, err := NewEquivocationDetector(set)
	if err != nil {
		return nil, err
	}
	if _, obsErr := det.ObserveQC(a.PrepareQC); obsErr != nil {
		return nil, obsErr
	}
	if _, obsErr := det.ObserveQC(a.QC()); obsErr != nil {
		return nil, obsErr
	}
	if _, obsErr := det.ObserveQC(b.PrepareQC); obsErr != nil {
		return nil, obsErr
	}
	if _, obsErr := det.ObserveQC(b.QC()); obsErr != nil {
		return nil, obsErr
	}
	return det.Evidence(), nil
}

// NewVoteEquivocationEvidence builds a canonical offline-verifiable EquivocationEvidence
// from two conflicting votes signed by the same authority at the same (ClusterID, Phase, View, Height).
func NewVoteEquivocationEvidence(set AuthoritySet, a, b Vote) (EquivocationEvidence, error) {
	if err := VerifyVote(set, a); err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: vote_a: %v", ErrInvalidEquivocation, err)
	}
	if err := VerifyVote(set, b); err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: vote_b: %v", ErrInvalidEquivocation, err)
	}
	if a.ClusterID != b.ClusterID || a.VoterID != b.VoterID || a.Phase != b.Phase || a.View != b.View || a.Height != b.Height {
		return EquivocationEvidence{}, fmt.Errorf("%w: votes do not share (cluster_id, voter_id, phase, view, height)", ErrInvalidEquivocation)
	}
	digA, err := a.TargetDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	digB, err := b.TargetDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	if digA == digB {
		return EquivocationEvidence{}, fmt.Errorf("%w: votes have identical target digest", ErrInvalidEquivocation)
	}
	va, vb := a.Clone(), b.Clone()
	if digA > digB {
		va, vb = vb, va
		digA, digB = digB, digA
	}
	proofHash := encodeDigestHex(hashEquivocationPayload(EquivocationVote, va.ClusterID, va.VoterID, va.View, va.Height, digA, digB))
	return EquivocationEvidence{
		Kind:        EquivocationVote,
		ClusterID:   va.ClusterID,
		AuthorityID: va.VoterID,
		View:        va.View,
		Height:      va.Height,
		VoteA:       &va,
		VoteB:       &vb,
		ProofHash:   proofHash,
	}, nil
}

// NewLockViolationEvidence builds a canonical offline-verifiable EquivocationEvidence proving
// that one authority signed commitVote (PhaseCommit at v1, h, value A — proving lock at v1)
// and then signed conflictingVote (PhasePrepare or PhaseCommit at v2 > v1, h, value B != A)
// without a strictly higher justifying PrepareQC (conflictingVote.JustifyView <= v1).
func NewLockViolationEvidence(set AuthoritySet, commitVote, conflictingVote Vote) (EquivocationEvidence, error) {
	if err := VerifyVote(set, commitVote); err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: commit_vote: %v", ErrInvalidEquivocation, err)
	}
	if err := VerifyVote(set, conflictingVote); err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: conflicting_vote: %v", ErrInvalidEquivocation, err)
	}
	if commitVote.Phase != PhaseCommit {
		return EquivocationEvidence{}, fmt.Errorf("%w: vote_a must be %q", ErrInvalidEquivocation, PhaseCommit)
	}
	if commitVote.ClusterID != conflictingVote.ClusterID || commitVote.VoterID != conflictingVote.VoterID || commitVote.Height != conflictingVote.Height {
		return EquivocationEvidence{}, fmt.Errorf("%w: votes do not share (cluster_id, voter_id, height)", ErrInvalidEquivocation)
	}
	if conflictingVote.View <= commitVote.View {
		return EquivocationEvidence{}, fmt.Errorf("%w: conflicting vote view %d must exceed locked commit view %d", ErrInvalidEquivocation, conflictingVote.View, commitVote.View)
	}
	valA, err := commitVote.ValueDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	valB, err := conflictingVote.ValueDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	if valA == valB {
		return EquivocationEvidence{}, fmt.Errorf("%w: votes agree on the same value", ErrInvalidEquivocation)
	}
	if conflictingVote.JustifyView > commitVote.View {
		return EquivocationEvidence{}, fmt.Errorf("%w: conflicting vote justified by higher view %d > %d (valid liveness unlock)", ErrInvalidEquivocation, conflictingVote.JustifyView, commitVote.View)
	}
	digA, err := commitVote.TargetDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	digB, err := conflictingVote.TargetDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	va, vb := commitVote.Clone(), conflictingVote.Clone()
	proofHash := encodeDigestHex(hashEquivocationPayload(EquivocationLockViolation, vb.ClusterID, vb.VoterID, vb.View, vb.Height, digA, digB))
	return EquivocationEvidence{
		Kind:        EquivocationLockViolation,
		ClusterID:   vb.ClusterID,
		AuthorityID: vb.VoterID,
		View:        vb.View,
		Height:      vb.Height,
		VoteA:       &va,
		VoteB:       &vb,
		ProofHash:   proofHash,
	}, nil
}

// NewProposalEquivocationEvidence builds a canonical offline-verifiable EquivocationEvidence
// from two conflicting proposals signed by the same authority at the same (ClusterID, View, Height).
func NewProposalEquivocationEvidence(set AuthoritySet, a, b Proposal) (EquivocationEvidence, error) {
	if err := VerifyProposalSignature(set, a); err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: proposal_a: %v", ErrInvalidEquivocation, err)
	}
	if err := VerifyProposalSignature(set, b); err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: proposal_b: %v", ErrInvalidEquivocation, err)
	}
	if a.ClusterID != b.ClusterID || a.ProposerID != b.ProposerID || a.View != b.View || a.Height != b.Height {
		return EquivocationEvidence{}, fmt.Errorf("%w: proposals do not share (cluster_id, proposer_id, view, height)", ErrInvalidEquivocation)
	}
	digA, err := a.TargetDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	digB, err := b.TargetDigest()
	if err != nil {
		return EquivocationEvidence{}, err
	}
	if digA == digB {
		return EquivocationEvidence{}, fmt.Errorf("%w: proposals have identical target digest", ErrInvalidEquivocation)
	}
	pa, pb := a.Clone(), b.Clone()
	if digA > digB {
		pa, pb = pb, pa
		digA, digB = digB, digA
	}
	proofHash := encodeDigestHex(hashEquivocationPayload(EquivocationProposal, pa.ClusterID, pa.ProposerID, pa.View, pa.Height, digA, digB))
	return EquivocationEvidence{
		Kind:        EquivocationProposal,
		ClusterID:   pa.ClusterID,
		AuthorityID: pa.ProposerID,
		View:        pa.View,
		Height:      pa.Height,
		ProposalA:   &pa,
		ProposalB:   &pb,
		ProofHash:   proofHash,
	}, nil
}

// VerifyEquivocation performs pure offline verification of a slashing EquivocationEvidence
// against set, covering same-view vote equivocation, same-view proposal equivocation,
// and cross-view lock-violation equivocation.
func VerifyEquivocation(set AuthoritySet, ev EquivocationEvidence) error {
	if err := set.Validate(); err != nil {
		return err
	}
	if err := validateClusterID(ev.ClusterID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
	}
	if _, ok := set.memberByID(ev.AuthorityID); !ok {
		return fmt.Errorf("%w: %q", ErrUnknownAuthority, ev.AuthorityID)
	}
	if ev.Height == 0 {
		return fmt.Errorf("%w: height must be >= 1", ErrInvalidEquivocation)
	}
	if !validHexHash(ev.ProofHash) {
		return fmt.Errorf("%w: invalid proof hash", ErrInvalidEquivocation)
	}
	var digA, digB string
	var err error
	orderedPair := false
	switch ev.Kind {
	case EquivocationVote:
		if ev.VoteA == nil || ev.VoteB == nil || ev.ProposalA != nil || ev.ProposalB != nil {
			return fmt.Errorf("%w: vote equivocation requires VoteA and VoteB only", ErrInvalidEquivocation)
		}
		if err := VerifyVote(set, *ev.VoteA); err != nil {
			return fmt.Errorf("%w: vote_a: %v", ErrInvalidEquivocation, err)
		}
		if err := VerifyVote(set, *ev.VoteB); err != nil {
			return fmt.Errorf("%w: vote_b: %v", ErrInvalidEquivocation, err)
		}
		if ev.VoteA.ClusterID != ev.ClusterID || ev.VoteB.ClusterID != ev.ClusterID ||
			ev.VoteA.VoterID != ev.AuthorityID || ev.VoteB.VoterID != ev.AuthorityID ||
			ev.VoteA.Phase != ev.VoteB.Phase ||
			ev.VoteA.View != ev.View || ev.VoteB.View != ev.View ||
			ev.VoteA.Height != ev.Height || ev.VoteB.Height != ev.Height {
			return fmt.Errorf("%w: vote metadata mismatch", ErrInvalidEquivocation)
		}
		digA, err = ev.VoteA.TargetDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
		digB, err = ev.VoteB.TargetDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
		if digA == digB {
			return fmt.Errorf("%w: conflicting votes have identical digest", ErrInvalidEquivocation)
		}
	case EquivocationLockViolation:
		orderedPair = true
		if ev.VoteA == nil || ev.VoteB == nil || ev.ProposalA != nil || ev.ProposalB != nil {
			return fmt.Errorf("%w: lock violation requires VoteA (commit) and VoteB (conflicting) only", ErrInvalidEquivocation)
		}
		if err := VerifyVote(set, *ev.VoteA); err != nil {
			return fmt.Errorf("%w: vote_a: %v", ErrInvalidEquivocation, err)
		}
		if err := VerifyVote(set, *ev.VoteB); err != nil {
			return fmt.Errorf("%w: vote_b: %v", ErrInvalidEquivocation, err)
		}
		if ev.VoteA.Phase != PhaseCommit {
			return fmt.Errorf("%w: vote_a must be %q", ErrInvalidEquivocation, PhaseCommit)
		}
		if ev.VoteA.ClusterID != ev.ClusterID || ev.VoteB.ClusterID != ev.ClusterID ||
			ev.VoteA.VoterID != ev.AuthorityID || ev.VoteB.VoterID != ev.AuthorityID ||
			ev.VoteA.Height != ev.Height || ev.VoteB.Height != ev.Height ||
			ev.VoteB.View != ev.View || ev.VoteB.View <= ev.VoteA.View {
			return fmt.Errorf("%w: lock violation metadata or view ordering invalid", ErrInvalidEquivocation)
		}
		valA, err := ev.VoteA.ValueDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
		valB, err := ev.VoteB.ValueDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
		if valA == valB {
			return fmt.Errorf("%w: lock violation votes agree on value", ErrInvalidEquivocation)
		}
		if ev.VoteB.JustifyView > ev.VoteA.View {
			return fmt.Errorf("%w: vote_b justified by higher view %d > %d", ErrInvalidEquivocation, ev.VoteB.JustifyView, ev.VoteA.View)
		}
		digA, err = ev.VoteA.TargetDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
		digB, err = ev.VoteB.TargetDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
	case EquivocationProposal:
		if ev.ProposalA == nil || ev.ProposalB == nil || ev.VoteA != nil || ev.VoteB != nil {
			return fmt.Errorf("%w: proposal equivocation requires ProposalA and ProposalB only", ErrInvalidEquivocation)
		}
		if err := VerifyProposalSignature(set, *ev.ProposalA); err != nil {
			return fmt.Errorf("%w: proposal_a: %v", ErrInvalidEquivocation, err)
		}
		if err := VerifyProposalSignature(set, *ev.ProposalB); err != nil {
			return fmt.Errorf("%w: proposal_b: %v", ErrInvalidEquivocation, err)
		}
		if ev.ProposalA.ClusterID != ev.ClusterID || ev.ProposalB.ClusterID != ev.ClusterID ||
			ev.ProposalA.ProposerID != ev.AuthorityID || ev.ProposalB.ProposerID != ev.AuthorityID ||
			ev.ProposalA.View != ev.View || ev.ProposalB.View != ev.View ||
			ev.ProposalA.Height != ev.Height || ev.ProposalB.Height != ev.Height {
			return fmt.Errorf("%w: proposal metadata mismatch", ErrInvalidEquivocation)
		}
		digA, err = ev.ProposalA.TargetDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
		digB, err = ev.ProposalB.TargetDigest()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
		}
		if digA == digB {
			return fmt.Errorf("%w: conflicting proposals have identical digest", ErrInvalidEquivocation)
		}
	default:
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidEquivocation, string(ev.Kind))
	}

	d1, d2 := digA, digB
	if !orderedPair && d1 > d2 {
		d1, d2 = d2, d1
	}
	wantHash := hashEquivocationPayload(ev.Kind, ev.ClusterID, ev.AuthorityID, ev.View, ev.Height, d1, d2)
	if !digestHexEqual(wantHash, ev.ProofHash) {
		return fmt.Errorf("%w: proof hash mismatch", ErrInvalidEquivocation)
	}
	return nil
}

type voteSlotKey struct {
	clusterID   string
	authorityID string
	phase       VotePhase
	view        uint64
	height      uint64
}

type proposalSlotKey struct {
	clusterID   string
	authorityID string
	view        uint64
	height      uint64
}

type heightAuthorityKey struct {
	clusterID   string
	authorityID string
	height      uint64
}

type observedVoteEntry struct {
	vote   Vote
	target [sha256.Size]byte
	val    [sha256.Size]byte
}

type clusterHeightKey struct {
	clusterID string
	height    uint64
}

type heightBucket struct {
	votes []voteSlotKey
	auths []heightAuthorityKey
	props []proposalSlotKey
}

// EquivocationDetector tracks cryptographically verified votes and proposals across both
// same-view slots and cross-view heights per authority within a quorum-anchored sliding
// height window, emitting offline-verifiable EquivocationEvidence on same-view double-signing
// AND cross-view safety lock violations regardless of message arrival order.
//
// Eviction watermarks (committedHeight per clusterID) advance ONLY on quorum-verified
// observations (ObserveQC and observeVerifiedEpochCommit), capped at +heightWindow per step,
// so a single Byzantine authority cannot poison the window with a far-future Vote/Proposal.
type EquivocationDetector struct {
	mu              sync.RWMutex
	authorities     AuthoritySet
	seenVotes       map[voteSlotKey]observedVoteEntry
	votesByHeight   map[heightAuthorityKey][]observedVoteEntry
	seenProposals   map[proposalSlotKey]Proposal
	byHeightIdx     map[clusterHeightKey]*heightBucket
	committedHeight map[string]uint64
	heightWindow    uint64
	evictCount      int
	evidence        map[string]EquivocationEvidence
	order           []string
}

// NewEquivocationDetector creates a thread-safe EquivocationDetector bound to set.
func NewEquivocationDetector(set AuthoritySet) (*EquivocationDetector, error) {
	if err := set.Validate(); err != nil {
		return nil, err
	}
	return &EquivocationDetector{
		authorities:     set.Clone(),
		seenVotes:       make(map[voteSlotKey]observedVoteEntry),
		votesByHeight:   make(map[heightAuthorityKey][]observedVoteEntry),
		seenProposals:   make(map[proposalSlotKey]Proposal),
		byHeightIdx:     make(map[clusterHeightKey]*heightBucket),
		committedHeight: make(map[string]uint64),
		heightWindow:    DefaultEquivocationWindowHeights,
		evidence:        make(map[string]EquivocationEvidence),
	}, nil
}

// advanceCommittedHeightLocked advances the quorum-verified height watermark for clusterID
// (capped at +heightWindow per step) and evicts heights at or below committedHeight-heightWindow.
// Callers MUST have verified a quorum certificate/commit before calling this method.
func (d *EquivocationDetector) advanceCommittedHeightLocked(clusterID string, height uint64) {
	if d.heightWindow == 0 {
		return
	}
	prev := d.committedHeight[clusterID]
	if height <= prev {
		return
	}
	next := height
	if next-prev > d.heightWindow {
		next = prev + d.heightWindow
	}
	d.committedHeight[clusterID] = next
	if next <= d.heightWindow {
		return
	}
	cutoff := next - d.heightWindow
	for ck, b := range d.byHeightIdx {
		if ck.clusterID == clusterID && ck.height <= cutoff {
			for _, vk := range b.votes {
				delete(d.seenVotes, vk)
			}
			for _, ak := range b.auths {
				delete(d.votesByHeight, ak)
			}
			for _, pk := range b.props {
				delete(d.seenProposals, pk)
			}
			delete(d.byHeightIdx, ck)
			d.evictCount++
		}
	}
	if d.evictCount >= int(d.heightWindow) {
		d.recompactMapsLocked()
	}
}

// inWindowLocked reports whether height is still within the active retention window anchored
// at the quorum-verified committedHeight for clusterID. Never advances committedHeight or evicts.
func (d *EquivocationDetector) inWindowLocked(clusterID string, height uint64) bool {
	if d.heightWindow == 0 {
		return true
	}
	ch := d.committedHeight[clusterID]
	return ch <= d.heightWindow || height > ch-d.heightWindow
}

func (d *EquivocationDetector) recompactMapsLocked() {
	nextVotes := make(map[voteSlotKey]observedVoteEntry, len(d.seenVotes))
	for k, v := range d.seenVotes {
		nextVotes[k] = v
	}
	nextByHeight := make(map[heightAuthorityKey][]observedVoteEntry, len(d.votesByHeight))
	for k, v := range d.votesByHeight {
		nextByHeight[k] = v
	}
	nextProposals := make(map[proposalSlotKey]Proposal, len(d.seenProposals))
	for k, v := range d.seenProposals {
		nextProposals[k] = v
	}
	nextIdx := make(map[clusterHeightKey]*heightBucket, len(d.byHeightIdx))
	for k, v := range d.byHeightIdx {
		nextIdx[k] = v
	}
	d.seenVotes = nextVotes
	d.votesByHeight = nextByHeight
	d.seenProposals = nextProposals
	d.byHeightIdx = nextIdx
	d.evictCount = 0
}

func (d *EquivocationDetector) bucketForHeightLocked(clusterID string, h uint64) *heightBucket {
	ck := clusterHeightKey{clusterID: clusterID, height: h}
	b, ok := d.byHeightIdx[ck]
	if !ok {
		b = &heightBucket{}
		d.byHeightIdx[ck] = b
	}
	return b
}

// ObserveVote verifies v (including any recursive JustifyQC chain) against the detector's
// AuthoritySet, observes all votes embedded in v.JustifyQC and its ancestors, and checks
// both same-view equivocation and cross-view lock violations (in either arrival order).
// Returns (nil, err) if v or its JustifyQC chain is invalid or from an unknown authority.
// Returns (nil, nil) if v is clean or an exact duplicate of an already-observed vote.
// Returns (&evidence, nil) when v (or its JustifyQC chain) proves equivocation or a lock violation.
func (d *EquivocationDetector) ObserveVote(v Vote) (*EquivocationEvidence, error) {
	if err := VerifyVote(d.authorities, v); err != nil {
		return nil, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	var firstEv *EquivocationEvidence
	if v.JustifyQC != nil {
		ev, err := d.observeVerifiedQCChainLocked(*v.JustifyQC, 0)
		if err != nil {
			return nil, err
		}
		if ev != nil {
			firstEv = ev
		}
	}
	ev, err := d.observeVerifiedVoteLocked(v)
	if err != nil {
		return nil, err
	}
	if ev != nil && firstEv == nil {
		firstEv = ev
	}
	return firstEv, nil
}

// ObserveQC verifies qc (recursively authenticating any JustifyQC chain) and observes
// every vote across qc and all its ancestor JustifyQCs for same-view equivocation and
// cross-view lock violations.
func (d *EquivocationDetector) ObserveQC(qc QuorumCertificate) (*EquivocationEvidence, error) {
	if err := VerifyQuorumCertificate(d.authorities, qc); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.advanceCommittedHeightLocked(qc.ClusterID, qc.Height)
	return d.observeVerifiedQCChainLocked(qc, 0)
}

// observeVerifiedEpochCommit observes both PrepareQC and commit Signatures of an already-verified
// EpochCommit without re-verifying Ed25519 signatures, cloning PrepareQC per CommitQC wrapper,
// or walking PrepareQC twice.
func (d *EquivocationDetector) observeVerifiedEpochCommit(commit EpochCommit) (*EquivocationEvidence, error) {
	prepHash, err := commit.PrepareQC.Hash()
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	d.advanceCommittedHeightLocked(commit.ClusterID, commit.Height)
	firstEv, err := d.observeVerifiedQCChainLocked(commit.PrepareQC, 0)
	if err != nil {
		return nil, err
	}
	prepRef := &commit.PrepareQC
	commitQCView := QuorumCertificate{
		ClusterID:      commit.ClusterID,
		QuorumMode:     commit.QuorumMode,
		Phase:          PhaseCommit,
		View:           commit.View,
		Height:         commit.Height,
		PrevCommitHash: commit.PrevCommitHash,
		StateRoot:      commit.StateRoot,
		PayloadHash:    commit.PayloadHash,
		TimestampUTC:   normalizeTimeIfUTC(commit.TimestampUTC),
		JustifyView:    commit.View,
		JustifyQCHash:  prepHash,
		JustifyQC:      prepRef,
		Signatures:     commit.Signatures,
	}
	ev2, err := d.observeQCSignaturesOnlyLocked(commitQCView)
	if err != nil {
		return nil, err
	}
	if firstEv == nil && ev2 != nil {
		firstEv = ev2
	}
	return firstEv, nil
}

func (d *EquivocationDetector) observeVerifiedQCChainLocked(qc QuorumCertificate, depth int) (*EquivocationEvidence, error) {
	if depth > MaxJustifyChainDepth {
		return nil, fmt.Errorf("%w: justify_qc chain exceeds max depth %d", ErrInvalidQuorumCert, MaxJustifyChainDepth)
	}
	var firstEv *EquivocationEvidence
	if qc.JustifyQC != nil {
		ev, err := d.observeVerifiedQCChainLocked(*qc.JustifyQC, depth+1)
		if err != nil {
			return nil, err
		}
		if ev != nil {
			firstEv = ev
		}
	}
	ev, err := d.observeQCSignaturesOnlyLocked(qc)
	if err != nil {
		return nil, err
	}
	if ev != nil && firstEv == nil {
		firstEv = ev
	}
	return firstEv, nil
}

func (d *EquivocationDetector) observeQCSignaturesOnlyLocked(qc QuorumCertificate) (*EquivocationEvidence, error) {
	targetBytes, err := qc.hashBytes()
	if err != nil {
		return nil, err
	}
	valBytes, err := qc.valueDigestBytes()
	if err != nil {
		return nil, err
	}
	if !d.inWindowLocked(qc.ClusterID, qc.Height) {
		return nil, nil
	}
	ts := normalizeTimeIfUTC(qc.TimestampUTC)
	var sharedJustify *QuorumCertificate
	var clonedJustify bool
	var firstEv *EquivocationEvidence

	for _, sig := range qc.Signatures {
		v := Vote{
			ClusterID:      qc.ClusterID,
			QuorumMode:     qc.QuorumMode,
			Phase:          qc.Phase,
			View:           qc.View,
			Height:         qc.Height,
			PrevCommitHash: qc.PrevCommitHash,
			StateRoot:      qc.StateRoot,
			PayloadHash:    qc.PayloadHash,
			TimestampUTC:   ts,
			JustifyView:    qc.JustifyView,
			JustifyQCHash:  qc.JustifyQCHash,
			JustifyQC:      qc.JustifyQC,
			VoterID:        sig.AuthorityID,
			Signature:      sig.Signature,
		}
		ev, obsErr := d.observeVerifiedVotePreHashedLocked(v, targetBytes, valBytes, func() Vote {
			if qc.JustifyQC != nil && !clonedJustify {
				jqc := qc.JustifyQC.Clone()
				sharedJustify = &jqc
				clonedJustify = true
			}
			cp := v
			cp.JustifyQC = sharedJustify
			cp.Signature = slices.Clone(sig.Signature)
			return cp
		})
		if obsErr != nil {
			return nil, obsErr
		}
		if ev != nil && firstEv == nil {
			firstEv = ev
		}
	}
	return firstEv, nil
}

func (d *EquivocationDetector) observeVerifiedVoteLocked(v Vote) (*EquivocationEvidence, error) {
	targetBytes, err := v.targetDigestBytes()
	if err != nil {
		return nil, err
	}
	valBytes := hashValueHeader(v.ClusterID, v.QuorumMode, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC)
	if !d.inWindowLocked(v.ClusterID, v.Height) {
		return nil, nil
	}
	return d.observeVerifiedVotePreHashedLocked(v, targetBytes, valBytes, v.Clone)
}

func (d *EquivocationDetector) observeVerifiedVotePreHashedLocked(
	v Vote,
	targetBytes, valBytes [sha256.Size]byte,
	cloneFn func() Vote,
) (*EquivocationEvidence, error) {
	slot := voteSlotKey{
		clusterID:   v.ClusterID,
		authorityID: v.VoterID,
		phase:       v.Phase,
		view:        v.View,
		height:      v.Height,
	}
	hKey := heightAuthorityKey{
		clusterID:   v.ClusterID,
		authorityID: v.VoterID,
		height:      v.Height,
	}

	// 1. Check same-(ClusterID, AuthorityID, Phase, View, Height) equivocation.
	if prev, exists := d.seenVotes[slot]; exists {
		if prev.target == targetBytes {
			return nil, nil
		}
		ev, err := NewVoteEquivocationEvidence(d.authorities, prev.vote, v)
		if err != nil {
			return nil, err
		}
		d.recordEvidenceLocked(ev)
		cloned := ev.Clone()
		return &cloned, nil
	}

	// 2. Check cross-view HotStuff/Raft lock violation against all prior votes at this height
	//    (handles both chronological and reverse arrival order).
	var lockEv *EquivocationEvidence
	for _, prior := range d.votesByHeight[hKey] {
		if prior.val == valBytes {
			continue
		}
		// Case A: prior is a PhaseCommit at lower view v1, v is conflicting at v2 > v1 with JustifyView <= v1.
		if prior.vote.Phase == PhaseCommit && v.View > prior.vote.View && v.JustifyView <= prior.vote.View {
			ev, err := NewLockViolationEvidence(d.authorities, prior.vote, v)
			if err == nil {
				d.recordEvidenceLocked(ev)
				if lockEv == nil {
					cloned := ev.Clone()
					lockEv = &cloned
				}
			}
		}
		// Case B (reverse arrival): v is a PhaseCommit at lower view v1, prior is conflicting at v2 > v1 with JustifyView <= v1.
		if v.Phase == PhaseCommit && prior.vote.View > v.View && prior.vote.JustifyView <= v.View {
			ev, err := NewLockViolationEvidence(d.authorities, v, prior.vote)
			if err == nil {
				d.recordEvidenceLocked(ev)
				if lockEv == nil {
					cloned := ev.Clone()
					lockEv = &cloned
				}
			}
		}
	}

	entry := observedVoteEntry{
		vote:   cloneFn(),
		target: targetBytes,
		val:    valBytes,
	}
	b := d.bucketForHeightLocked(v.ClusterID, v.Height)
	d.seenVotes[slot] = entry
	b.votes = append(b.votes, slot)
	if _, hadAuth := d.votesByHeight[hKey]; !hadAuth {
		b.auths = append(b.auths, hKey)
	}
	d.votesByHeight[hKey] = append(d.votesByHeight[hKey], entry)
	return lockEv, nil
}

// ObserveProposal verifies p's signature against the detector's AuthoritySet and records it.
// Returns (&evidence, nil) if the same authority signed two distinct proposals for
// the same (ClusterID, View, Height).
func (d *EquivocationDetector) ObserveProposal(p Proposal) (*EquivocationEvidence, error) {
	if err := VerifyProposalSignature(d.authorities, p); err != nil {
		return nil, err
	}
	target, err := p.targetDigestBytes()
	if err != nil {
		return nil, err
	}
	key := proposalSlotKey{
		clusterID:   p.ClusterID,
		authorityID: p.ProposerID,
		view:        p.View,
		height:      p.Height,
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.inWindowLocked(p.ClusterID, p.Height) {
		return nil, nil
	}
	prev, exists := d.seenProposals[key]
	if !exists {
		d.seenProposals[key] = p.Clone()
		b := d.bucketForHeightLocked(p.ClusterID, p.Height)
		b.props = append(b.props, key)
		return nil, nil
	}
	prevTarget, err := prev.targetDigestBytes()
	if err != nil {
		return nil, err
	}
	if prevTarget == target {
		return nil, nil
	}
	ev, err := NewProposalEquivocationEvidence(d.authorities, prev, p)
	if err != nil {
		return nil, err
	}
	d.recordEvidenceLocked(ev)
	cloned := ev.Clone()
	return &cloned, nil
}

// Evidence returns a deep-cloned slice of all EquivocationEvidence proofs observed so far.
func (d *EquivocationDetector) Evidence() []EquivocationEvidence {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.order) == 0 {
		return nil
	}
	out := make([]EquivocationEvidence, len(d.order))
	for i, hash := range d.order {
		out[i] = d.evidence[hash].Clone()
	}
	return out
}

func (d *EquivocationDetector) recordEvidenceLocked(ev EquivocationEvidence) {
	if _, exists := d.evidence[ev.ProofHash]; !exists {
		d.evidence[ev.ProofHash] = ev.Clone()
		d.order = append(d.order, ev.ProofHash)
	}
}

func votesFromQC(qc QuorumCertificate) []Vote {
	out := make([]Vote, len(qc.Signatures))
	ts := normalizeTimeIfUTC(qc.TimestampUTC)
	var sharedJustify *QuorumCertificate
	if qc.JustifyQC != nil {
		jqc := qc.JustifyQC.Clone()
		sharedJustify = &jqc
	}
	for i, sig := range qc.Signatures {
		out[i] = Vote{
			ClusterID:      qc.ClusterID,
			QuorumMode:     qc.QuorumMode,
			Phase:          qc.Phase,
			View:           qc.View,
			Height:         qc.Height,
			PrevCommitHash: qc.PrevCommitHash,
			StateRoot:      qc.StateRoot,
			PayloadHash:    qc.PayloadHash,
			TimestampUTC:   ts,
			JustifyView:    qc.JustifyView,
			JustifyQCHash:  qc.JustifyQCHash,
			JustifyQC:      sharedJustify,
			VoterID:        sig.AuthorityID,
			Signature:      slices.Clone(sig.Signature),
		}
	}
	return out
}

func domainTranscriptBytes(domain string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(raw)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	msg := make([]byte, len(domain)+sha256.Size)
	copy(msg, domain)
	copy(msg[len(domain):], sum[:])
	return msg, nil
}

func domainHashHex(domain string, payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(raw)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return encodeDigestHex(sum), nil
}

func validateClusterID(id string) error {
	if !validIdentifier(id, MaxClusterIDLen) {
		return fmt.Errorf("%w: %q", ErrInvalidClusterID, id)
	}
	return nil
}

func validateAuthorityID(id string) error {
	if !validIdentifier(id, MaxAuthorityIDLen) {
		return fmt.Errorf("%w: invalid authority ID %q", ErrInvalidAuthority, id)
	}
	return nil
}

func validIdentifier(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validHexHash(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validateTimestampUTC(ts time.Time) error {
	if ts.IsZero() {
		return fmt.Errorf("%w: zero timestamp", ErrInvalidTimestamp)
	}
	if _, offset := ts.Zone(); offset != 0 {
		return fmt.Errorf("%w: non-UTC offset %d", ErrInvalidTimestamp, offset)
	}
	y := ts.UTC().Year()
	if y < 1 || y > 9999 {
		return fmt.Errorf("%w: year %d out of RFC3339 range", ErrInvalidTimestamp, y)
	}
	return nil
}

func normalizeTimeIfUTC(ts time.Time) time.Time {
	if ts.IsZero() {
		return ts
	}
	if _, offset := ts.Zone(); offset == 0 {
		return ts.UTC().Truncate(0)
	}
	return ts
}

var ed25519IdentityPoint = [ed25519.PublicKeySize]byte{1}

func validateEd25519PubKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("expected %d-byte Ed25519 public key, got %d", ed25519.PublicKeySize, len(pub))
	}
	var allZero byte
	for _, b := range pub {
		allZero |= b
	}
	if allZero == 0 {
		return errors.New("all-zero Ed25519 public key")
	}
	if bytes.Equal(pub, ed25519IdentityPoint[:]) {
		return errors.New("degenerate identity Ed25519 public key")
	}
	return nil
}

func validateEd25519PrivKey(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: expected %d-byte Ed25519 private key, got %d", ErrInvalidSignature, ed25519.PrivateKeySize, len(priv))
	}
	want := ed25519.NewKeyFromSeed(priv.Seed())
	if !bytes.Equal(want, priv) {
		return fmt.Errorf("%w: corrupted Ed25519 private key", ErrInvalidSignature)
	}
	return nil
}

func validateCommitHeaderFields(clusterID string, mode QuorumMode, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time) error {
	if err := validateClusterID(clusterID); err != nil {
		return err
	}
	if err := mode.Validate(); err != nil {
		return err
	}
	if height == 0 {
		return errors.New("height must be >= 1")
	}
	if !validHexHash(prevHash) {
		return fmt.Errorf("prev_commit_hash: %w", ErrInvalidHash)
	}
	if height == 1 && prevHash != GenesisPrevCommitHash {
		return errors.New("height 1 must reference genesis prev commit hash")
	}
	if height > 1 && prevHash == GenesisPrevCommitHash {
		return fmt.Errorf("height %d cannot reference genesis prev commit hash", height)
	}
	if !validHexHash(stateRoot) {
		return fmt.Errorf("state_root: %w", ErrInvalidHash)
	}
	if !validHexHash(payloadHash) {
		return fmt.Errorf("payload_hash: %w", ErrInvalidHash)
	}
	if err := validateTimestampUTC(ts); err != nil {
		return err
	}
	return nil
}

func validatePhaseJustification(phase VotePhase, view, justifyView uint64, justifyQCHash string) error {
	if err := phase.Validate(); err != nil {
		return err
	}
	switch phase {
	case PhasePrepare:
		if justifyQCHash == "" {
			if justifyView != 0 {
				return errors.New("justify_view must be 0 when justify_qc_hash is empty")
			}
			return nil
		}
		if !validHexHash(justifyQCHash) {
			return fmt.Errorf("justify_qc_hash: %w", ErrInvalidHash)
		}
		if justifyView >= view {
			return fmt.Errorf("prepare justify_view %d must be < view %d", justifyView, view)
		}
		return nil
	case PhaseCommit:
		if !validHexHash(justifyQCHash) {
			return fmt.Errorf("commit vote requires valid prepare justify_qc_hash: %w", ErrInvalidHash)
		}
		if justifyView != view {
			return fmt.Errorf("commit justify_view %d must equal view %d", justifyView, view)
		}
		return nil
	default:
		return ErrInvalidPhase
	}
}

func validateQCHeader(qc QuorumCertificate) error {
	if err := validateCommitHeaderFields(qc.ClusterID, qc.QuorumMode, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidQuorumCert, err)
	}
	if err := validatePhaseJustification(qc.Phase, qc.View, qc.JustifyView, qc.JustifyQCHash); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidQuorumCert, err)
	}
	return nil
}

func validateProposalHeader(p Proposal) error {
	if err := validateCommitHeaderFields(p.ClusterID, p.QuorumMode, p.Height, p.PrevCommitHash, p.StateRoot, p.PayloadHash, p.TimestampUTC); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if err := validateAuthorityID(p.ProposerID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if p.JustifyQC != nil {
		if err := validateQCHeader(*p.JustifyQC); err != nil {
			return fmt.Errorf("%w: justify_qc: %v", ErrInvalidProposal, err)
		}
		if p.JustifyQC.Phase != PhasePrepare || p.JustifyQC.View >= p.View {
			return fmt.Errorf("%w: invalid justify_qc phase or view", ErrInvalidProposal)
		}
	}
	return nil
}

func validateVoteJustifyPresence(v Vote) error {
	switch v.Phase {
	case PhasePrepare:
		if v.JustifyQC == nil && (v.JustifyView != 0 || v.JustifyQCHash != "") {
			return fmt.Errorf("%w: unauthenticated justify_view/justify_qc_hash without justify_qc", ErrInvalidVote)
		}
		if v.JustifyQC != nil {
			jHash, err := v.JustifyQC.Hash()
			if err != nil {
				return fmt.Errorf("%w: justify_qc: %v", ErrInvalidVote, err)
			}
			if v.JustifyView != v.JustifyQC.View || v.JustifyQCHash != jHash {
				return fmt.Errorf("%w: justify_view/justify_qc_hash does not match justify_qc", ErrInvalidVote)
			}
		}
		return nil
	case PhaseCommit:
		if v.JustifyQC == nil {
			return fmt.Errorf("%w: commit vote requires prepare justify_qc", ErrInvalidVote)
		}
		jHash, err := v.JustifyQC.Hash()
		if err != nil {
			return fmt.Errorf("%w: justify_qc: %v", ErrInvalidVote, err)
		}
		if v.JustifyView != v.JustifyQC.View || v.JustifyQCHash != jHash {
			return fmt.Errorf("%w: commit justify_view/justify_qc_hash does not match justify_qc", ErrInvalidVote)
		}
		return nil
	default:
		return ErrInvalidPhase
	}
}

func validateVoteHeader(v Vote) error {
	if err := validateCommitHeaderFields(v.ClusterID, v.QuorumMode, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidVote, err)
	}
	if err := validatePhaseJustification(v.Phase, v.View, v.JustifyView, v.JustifyQCHash); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidVote, err)
	}
	if err := validateAuthorityID(v.VoterID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidVote, err)
	}
	return nil
}

func validateViewChangeHeader(v ViewChangeVote) error {
	if err := validateClusterID(v.ClusterID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidViewChange, err)
	}
	if err := v.QuorumMode.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidViewChange, err)
	}
	if v.NewView == 0 {
		return fmt.Errorf("%w: new_view must be >= 1", ErrInvalidViewChange)
	}
	if !validHexHash(v.HeadCommitHash) {
		return fmt.Errorf("%w: head_commit_hash: %w", ErrInvalidViewChange, ErrInvalidHash)
	}
	if v.CommittedHeight == 0 && v.HeadCommitHash != GenesisPrevCommitHash {
		return fmt.Errorf("%w: committed_height 0 must reference genesis hash", ErrInvalidViewChange)
	}
	if v.CommittedHeight > 0 && v.HeadCommitHash == GenesisPrevCommitHash {
		return fmt.Errorf("%w: committed_height %d cannot reference genesis hash", ErrInvalidViewChange, v.CommittedHeight)
	}
	if v.LockedQC != nil {
		if err := validateQCHeader(*v.LockedQC); err != nil {
			return fmt.Errorf("%w: locked_qc: %v", ErrInvalidViewChange, err)
		}
		if v.LockedQC.Phase != PhasePrepare || v.LockedQC.View >= v.NewView {
			return fmt.Errorf("%w: locked_qc must be PhasePrepare with view < new_view", ErrInvalidViewChange)
		}
	}
	if err := validateAuthorityID(v.VoterID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidViewChange, err)
	}
	return nil
}

func cloneAuthoritySignatures(in []AuthoritySignature) []AuthoritySignature {
	if len(in) == 0 {
		return nil
	}
	out := make([]AuthoritySignature, len(in))
	for i, s := range in {
		out[i] = s.Clone()
	}
	return out
}
