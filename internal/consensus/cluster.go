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
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/consensus/internal/consensuscore"
)

const (
	ProposalDomain                   = "nexum/consensus/proposal/v3\x00"
	VoteDomain                       = "nexum/consensus/vote/v3\x00"
	CommitDomain                     = "nexum/consensus/commit/v3\x00"
	ValueDomain                      = "nexum/consensus/value/v3\x00"
	QCDomain                         = "nexum/consensus/qc/v3\x00"
	ViewChangeDomain                 = "nexum/consensus/view-change/v3\x00"
	EquivocationDomain               = "nexum/consensus/equivocation/v3\x00"
	AuthoritySetDomain               = "nexum/consensus/authority-set/v3\x00"
	GenesisPrevCommitHash            = "0000000000000000000000000000000000000000000000000000000000000000"
	MaxAuthorityMembers              = 256
	MaxClusterIDLen                  = 128
	MaxAuthorityIDLen                = 128
	MaxJustifyChainDepth             = 64
	DefaultEquivocationWindowHeights = uint64(256)
)

type QuorumMode string

const (
	QuorumMajority QuorumMode = "raft_majority"
	QuorumBFT      QuorumMode = "hotstuff_bft"
)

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

var sentinelMap = map[string]error{
	"ErrInvalidQuorumMode":   ErrInvalidQuorumMode,
	"ErrInvalidPhase":        ErrInvalidPhase,
	"ErrEmptyAuthoritySet":   ErrEmptyAuthoritySet,
	"ErrInvalidAuthority":    ErrInvalidAuthority,
	"ErrInvalidClusterID":    ErrInvalidClusterID,
	"ErrInvalidHash":         ErrInvalidHash,
	"ErrInvalidTimestamp":    ErrInvalidTimestamp,
	"ErrInvalidProposal":     ErrInvalidProposal,
	"ErrInvalidVote":         ErrInvalidVote,
	"ErrInvalidViewChange":   ErrInvalidViewChange,
	"ErrInvalidSignature":    ErrInvalidSignature,
	"ErrUnknownAuthority":    ErrUnknownAuthority,
	"ErrDuplicateSigner":     ErrDuplicateSigner,
	"ErrUnsortedSigners":     ErrUnsortedSigners,
	"ErrInsufficientQuorum":  ErrInsufficientQuorum,
	"ErrInvalidQuorumCert":   ErrInvalidQuorumCert,
	"ErrInvalidEpochCommit":  ErrInvalidEpochCommit,
	"ErrBrokenEpochChain":    ErrBrokenEpochChain,
	"ErrEmptyEpochChain":     ErrEmptyEpochChain,
	"ErrNotLeader":           ErrNotLeader,
	"ErrStaleView":           ErrStaleView,
	"ErrStaleHeight":         ErrStaleHeight,
	"ErrPrevCommitMismatch":  ErrPrevCommitMismatch,
	"ErrProposalMismatch":    ErrProposalMismatch,
	"ErrProposalConflict":    ErrProposalConflict,
	"ErrNoActiveProposal":    ErrNoActiveProposal,
	"ErrMissingPrepareQC":    ErrMissingPrepareQC,
	"ErrSafetyLockViolation": ErrSafetyLockViolation,
	"ErrEquivocation":        ErrEquivocation,
	"ErrInvalidEquivocation": ErrInvalidEquivocation,
}

func mapConsensusErr(e consensuscore.ConsensusErr) error {
	if e.Sentinel == "ErrHeader" {
		return errors.New(e.Reason)
	}
	base := sentinelMap[e.Sentinel]
	if base == nil {
		return errors.New(e.Reason)
	}
	for k, inner := range sentinelMap {
		if inner != base && strings.Contains(e.Reason, k+":") {
			return fmt.Errorf("%w: %w: %s", base, inner, e.Reason)
		}
	}
	return fmt.Errorf("%w: %s", base, e.Reason)
}

func unitResult(res consensuscore.F5Result[consensuscore.F5Unit, consensuscore.ConsensusErr], trap error, fallback error) error {
	if trap != nil {
		return fmt.Errorf("%w: %v", fallback, trap)
	}
	if !res.Ok {
		return mapConsensusErr(res.Err)
	}
	return nil
}

func (m QuorumMode) Validate() error {
	res, err := consensuscore.TryValidateQuorumMode(string(m))
	return unitResult(res, err, ErrInvalidQuorumMode)
}

func (p VotePhase) Validate() error {
	res, err := consensuscore.TryValidateVotePhase(string(p))
	return unitResult(res, err, ErrInvalidPhase)
}

func QuorumSizeFor(n int, mode QuorumMode) (int, error) {
	res, err := consensuscore.TryQuorumSizeFor(int64(n), string(mode))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidQuorumMode, err)
	}
	if !res.Ok {
		return 0, mapConsensusErr(res.Err)
	}
	return int(res.Val), nil
}

func MaxFaultsFor(n int, mode QuorumMode) (int, error) {
	res, err := consensuscore.TryMaxFaultsFor(int64(n), string(mode))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidQuorumMode, err)
	}
	if !res.Ok {
		return 0, mapConsensusErr(res.Err)
	}
	return int(res.Val), nil
}

type AuthorityMember struct {
	ID     string            `json:"id"`
	PubKey ed25519.PublicKey `json:"pub_key"`
}

func (m AuthorityMember) Clone() AuthorityMember {
	return AuthorityMember{ID: m.ID, PubKey: slices.Clone(m.PubKey)}
}

type AuthoritySet struct {
	Members []AuthorityMember `json:"members"`
}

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
	slices.SortFunc(cloned, func(a, b AuthorityMember) int { return cmp.Compare(a.ID, b.ID) })
	set := AuthoritySet{Members: cloned}
	if err := set.Validate(); err != nil {
		return AuthoritySet{}, err
	}
	return set, nil
}

func (s AuthoritySet) Validate() error {
	if len(s.Members) == 0 {
		return ErrEmptyAuthoritySet
	}
	if len(s.Members) > MaxAuthorityMembers {
		return fmt.Errorf("%w: %d exceeds max %d", ErrInvalidAuthority, len(s.Members), MaxAuthorityMembers)
	}
	ids := make([]string, len(s.Members))
	seenKeys := make(map[[ed25519.PublicKeySize]byte]string, len(s.Members))
	for i, m := range s.Members {
		if len(m.ID) > 1024 {
			return fmt.Errorf("%w: invalid authority ID %q", ErrInvalidAuthority, m.ID)
		}
		ids[i] = m.ID
		if err := validateEd25519PubKey(m.PubKey); err != nil {
			return fmt.Errorf("%w: member %q: %v", ErrInvalidAuthority, m.ID, err)
		}
		var keyArr [ed25519.PublicKeySize]byte
		copy(keyArr[:], m.PubKey)
		if existing, dup := seenKeys[keyArr]; dup {
			return fmt.Errorf("%w: duplicate public key shared by %q and %q", ErrInvalidAuthority, existing, m.ID)
		}
		seenKeys[keyArr] = m.ID
	}
	res, err := consensuscore.TryValidateAuthorityIds(ids)
	return unitResult(res, err, ErrInvalidAuthority)
}

func (s AuthoritySet) authorityIDs() []string {
	ids := make([]string, len(s.Members))
	for i, m := range s.Members {
		ids[i] = m.ID
	}
	return ids
}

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

func (s AuthoritySet) Len() int { return len(s.Members) }

func (s AuthoritySet) memberByID(id string) (AuthorityMember, bool) {
	idx, ok := slices.BinarySearchFunc(s.Members, id, func(m AuthorityMember, target string) int { return cmp.Compare(m.ID, target) })
	if ok {
		return s.Members[idx], true
	}
	return AuthorityMember{}, false
}

func (s AuthoritySet) Lookup(id string) (AuthorityMember, bool) {
	m, ok := s.memberByID(id)
	if !ok {
		return AuthorityMember{}, false
	}
	return m.Clone(), true
}

func (s AuthoritySet) Contains(id string) bool {
	_, ok := s.memberByID(id)
	return ok
}

func (s AuthoritySet) QuorumSize(mode QuorumMode) (int, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	return QuorumSizeFor(len(s.Members), mode)
}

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
	res, err := consensuscore.TryLeaderIdForView(s.authorityIDs(), view)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrEmptyAuthoritySet, err)
	}
	if !res.Ok {
		return "", mapConsensusErr(res.Err)
	}
	return res.Val, nil
}

func (s AuthoritySet) LeaderForView(view uint64) (AuthorityMember, error) {
	id, err := s.leaderIDForView(view)
	if err != nil {
		return AuthorityMember{}, err
	}
	m, _ := s.memberByID(id)
	return m.Clone(), nil
}

func (s AuthoritySet) Hash() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	buf := append(make([]byte, 0, 1024), AuthoritySetDomain...)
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
	return hashValueHeader(p.ClusterID, p.QuorumMode, p.Height, p.PrevCommitHash, p.StateRoot, p.PayloadHash, p.TimestampUTC)
}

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
	return hashQCHeader(p.ClusterID, p.QuorumMode, PhasePrepare, p.View, p.Height, p.PrevCommitHash, p.StateRoot, p.PayloadHash, p.TimestampUTC, jView, jHash)
}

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
	return hashValueHeader(v.ClusterID, v.QuorumMode, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC)
}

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
	return hashQCHeader(v.ClusterID, v.QuorumMode, v.Phase, v.View, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC, v.JustifyView, v.JustifyQCHash)
}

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

func (v ViewChangeVote) Clone() ViewChangeVote {
	out := v
	if v.LockedQC != nil {
		qc := v.LockedQC.Clone()
		out.LockedQC = &qc
	}
	out.Signature = slices.Clone(v.Signature)
	return out
}

type AuthoritySignature struct {
	AuthorityID string `json:"authority_id"`
	Signature   []byte `json:"signature"`
}

func (s AuthoritySignature) Clone() AuthoritySignature {
	return AuthoritySignature{AuthorityID: s.AuthorityID, Signature: slices.Clone(s.Signature)}
}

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

func (qc QuorumCertificate) Clone() QuorumCertificate { return qc.cloneDepth(0) }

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
	return hashValueHeader(qc.ClusterID, qc.QuorumMode, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC)
}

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
	return hashQCHeader(qc.ClusterID, qc.QuorumMode, qc.Phase, qc.View, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC, qc.JustifyView, qc.JustifyQCHash)
}

func (qc QuorumCertificate) toSummary() (consensuscore.QCSummary, error) {
	val, err := qc.ValueDigest()
	if err != nil {
		return consensuscore.QCSummary{}, err
	}
	h, err := qc.Hash()
	if err != nil {
		return consensuscore.QCSummary{}, err
	}
	return consensuscore.QCSummary{
		Valid:            true,
		ClusterId:        qc.ClusterID,
		QuorumMode:       string(qc.QuorumMode),
		Phase:            string(qc.Phase),
		View:             qc.View,
		Height:           qc.Height,
		PrevCommitHash:   qc.PrevCommitHash,
		StateRoot:        qc.StateRoot,
		PayloadHash:      qc.PayloadHash,
		TimestampRfc3339: qc.TimestampUTC.UTC().Format(time.RFC3339Nano),
		ValDigest:        val,
		QcHash:           h,
	}, nil
}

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

func (c EpochCommit) Clone() EpochCommit {
	out := c
	out.TimestampUTC = normalizeTimeIfUTC(c.TimestampUTC)
	out.PrepareQC = c.PrepareQC.Clone()
	out.Signatures = cloneAuthoritySignatures(c.Signatures)
	return out
}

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
	return hashValueHeader(c.ClusterID, c.QuorumMode, c.Height, c.PrevCommitHash, c.StateRoot, c.PayloadHash, c.TimestampUTC)
}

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

type EquivocationKind string

const (
	EquivocationVote          EquivocationKind = "vote"
	EquivocationProposal      EquivocationKind = "proposal"
	EquivocationLockViolation EquivocationKind = "lock_violation"
)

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

type EquivocationError struct {
	Evidence EquivocationEvidence
}

func (e *EquivocationError) Error() string {
	return fmt.Sprintf("%s: kind=%s authority=%s cluster=%s view=%d height=%d proof=%s",
		ErrEquivocation.Error(), e.Evidence.Kind, e.Evidence.AuthorityID,
		e.Evidence.ClusterID, e.Evidence.View, e.Evidence.Height, e.Evidence.ProofHash)
}

func (e *EquivocationError) Unwrap() error { return ErrEquivocation }

// Used by canonical transcript tests in consensus_test.go.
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
	return hashDomainValueHeader(CommitDomain, c.ClusterID, c.QuorumMode, c.Height, c.PrevCommitHash, c.StateRoot, c.PayloadHash, c.TimestampUTC)
}

func appendJSONString(dst []byte, s string) []byte {
	if utf8.ValidString(s) && len(s) <= 1024 {
		if q, err := consensuscore.TryFormatJsonStringAscii(s); err == nil && q.Ok {
			return append(dst, q.Val...)
		}
	}
	encoded, _ := json.Marshal(s)
	return append(dst, encoded...)
}

func jsonToken(s string) string {
	return string(appendJSONString(make([]byte, 0, len(s)+8), s))
}

func encodeDigestHex(sum [sha256.Size]byte) string {
	var out [sha256.Size * 2]byte
	hex.Encode(out[:], sum[:])
	return string(out[:])
}

func digestHexEqual(sum [sha256.Size]byte, hexStr string) bool {
	return encodeDigestHex(sum) == hexStr
}

func hashValueHeader(clusterID string, mode QuorumMode, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time) ([sha256.Size]byte, error) {
	return hashDomainValueHeader(ValueDomain, clusterID, mode, height, prevHash, stateRoot, payloadHash, ts)
}

func hashDomainValueHeader(domain, clusterID string, mode QuorumMode, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time) ([sha256.Size]byte, error) {
	res, err := consensuscore.TryFormatValueHeaderPayload(
		domain,
		jsonToken(clusterID),
		jsonToken(string(mode)),
		height,
		jsonToken(prevHash),
		jsonToken(stateRoot),
		jsonToken(payloadHash),
		ts.UTC().Format(time.RFC3339Nano),
	)
	if err != nil || !res.Ok {
		return [sha256.Size]byte{}, fmt.Errorf("consensus: failed to format value header payload")
	}
	return sha256.Sum256([]byte(res.Val)), nil
}

func hashQCHeader(clusterID string, mode QuorumMode, phase VotePhase, view, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time, justifyView uint64, justifyQCHash string) ([sha256.Size]byte, error) {
	res, err := consensuscore.TryFormatQcHeaderPayload(
		QCDomain,
		jsonToken(clusterID),
		jsonToken(string(mode)),
		jsonToken(string(phase)),
		view,
		height,
		jsonToken(prevHash),
		jsonToken(stateRoot),
		jsonToken(payloadHash),
		ts.UTC().Format(time.RFC3339Nano),
		justifyView,
		jsonToken(justifyQCHash),
		justifyQCHash != "",
	)
	if err != nil || !res.Ok {
		return [sha256.Size]byte{}, fmt.Errorf("consensus: failed to format QC header payload")
	}
	return sha256.Sum256([]byte(res.Val)), nil
}

func hashEquivocationPayload(kind EquivocationKind, clusterID, authorityID string, view, height uint64, digestA, digestB string) ([sha256.Size]byte, error) {
	res, err := consensuscore.TryFormatEquivocationPayload(
		EquivocationDomain,
		jsonToken(string(kind)),
		jsonToken(clusterID),
		jsonToken(authorityID),
		view,
		height,
		jsonToken(digestA),
		jsonToken(digestB),
	)
	if err != nil || !res.Ok {
		return [sha256.Size]byte{}, fmt.Errorf("consensus: failed to format equivocation payload")
	}
	return sha256.Sum256([]byte(res.Val)), nil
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
	res, err := consensuscore.TryFormatProposalTranscript(
		jsonToken(p.ClusterID),
		jsonToken(string(p.QuorumMode)),
		p.View,
		p.Height,
		jsonToken(p.PrevCommitHash),
		jsonToken(p.StateRoot),
		jsonToken(p.PayloadHash),
		p.TimestampUTC.UTC().Format(time.RFC3339Nano),
		jView,
		jsonToken(jHash),
		jHash != "",
		jsonToken(p.ProposerID),
	)
	if err != nil || !res.Ok {
		return fmt.Errorf("%w: failed to format proposal transcript", ErrInvalidProposal)
	}
	buf := append(make([]byte, 0, len(ProposalDomain)+len(res.Val)), ProposalDomain...)
	buf = append(buf, res.Val...)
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
	return slices.Clone(msg[:]), nil
}

func voteTranscriptBytes(clusterID string, mode QuorumMode, phase VotePhase, view, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time, jView uint64, jHash, voterID string) ([sha256.Size]byte, error) {
	res, err := consensuscore.TryFormatQcHeaderPayload(
		VoteDomain,
		jsonToken(clusterID),
		jsonToken(string(mode)),
		jsonToken(string(phase)),
		view,
		height,
		jsonToken(prevHash),
		jsonToken(stateRoot),
		jsonToken(payloadHash),
		ts.UTC().Format(time.RFC3339Nano),
		jView,
		jsonToken(jHash),
		jHash != "",
	)
	if err != nil || !res.Ok || len(res.Val) == 0 {
		return [sha256.Size]byte{}, fmt.Errorf("%w: failed to format vote transcript", ErrInvalidVote)
	}
	hdr := res.Val
	b := make([]byte, 0, len(hdr)+16+len(voterID)*2)
	b = append(b, hdr[:len(hdr)-1]...)
	b = append(b, `,"voter_id":`...)
	b = appendJSONString(b, voterID)
	b = append(b, '}')
	return sha256.Sum256(b), nil
}

func fillVoteSigningMsgValidated(v Vote, dst *[len(VoteDomain) + sha256.Size]byte) error {
	digest, err := voteTranscriptBytes(v.ClusterID, v.QuorumMode, v.Phase, v.View, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC, v.JustifyView, v.JustifyQCHash, v.VoterID)
	if err != nil {
		return err
	}
	copy(dst[:len(VoteDomain)], VoteDomain)
	copy(dst[len(VoteDomain):], digest[:])
	return nil
}

func fillVoteSigningMsg(v Vote, dst *[len(VoteDomain) + sha256.Size]byte) error {
	if err := validateVoteHeader(v); err != nil {
		return err
	}
	return fillVoteSigningMsgValidated(v, dst)
}

func voteSigningBytes(v Vote) ([]byte, error) {
	var msg [len(VoteDomain) + sha256.Size]byte
	if err := fillVoteSigningMsg(v, &msg); err != nil {
		return nil, err
	}
	return slices.Clone(msg[:]), nil
}

func fillViewChangeSigningMsg(v ViewChangeVote, dst *[len(ViewChangeDomain) + sha256.Size]byte) error {
	if err := validateViewChangeHeader(v); err != nil {
		return err
	}
	lView, lHash, err := justifyFieldsFromQC(v.LockedQC)
	if err != nil {
		return fmt.Errorf("%w: locked_qc: %v", ErrInvalidViewChange, err)
	}
	res, err := consensuscore.TryFormatViewChangeTranscript(
		jsonToken(v.ClusterID),
		jsonToken(string(v.QuorumMode)),
		v.NewView,
		v.CommittedHeight,
		jsonToken(v.HeadCommitHash),
		lView,
		jsonToken(lHash),
		lHash != "",
		jsonToken(v.VoterID),
	)
	if err != nil || !res.Ok {
		return fmt.Errorf("%w: failed to format view-change transcript", ErrInvalidViewChange)
	}
	buf := append(make([]byte, 0, len(ViewChangeDomain)+len(res.Val)), ViewChangeDomain...)
	buf = append(buf, res.Val...)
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
	return slices.Clone(msg[:]), nil
}

func SignProposal(priv ed25519.PrivateKey, p Proposal) (Proposal, error) {
	if err := validateEd25519PrivKey(priv); err != nil {
		return Proposal{}, err
	}
	out := p.Clone()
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
		jView, jHash, err := justifyFieldsFromQC(out.JustifyQC)
		if err != nil {
			return Vote{}, fmt.Errorf("%w: justify_qc: %v", ErrInvalidVote, err)
		}
		out.JustifyView = jView
		out.JustifyQCHash = jHash
	}
	if err := validateVoteHeaderWithPresence(out, true); err != nil {
		return Vote{}, err
	}
	var msg [len(VoteDomain) + sha256.Size]byte
	if err := fillVoteSigningMsgValidated(out, &msg); err != nil {
		return Vote{}, err
	}
	out.Signature = ed25519.Sign(priv, msg[:])
	return out, nil
}

func SignVote(priv ed25519.PrivateKey, v Vote) (Vote, error) {
	if err := validateEd25519PrivKey(priv); err != nil {
		return Vote{}, err
	}
	return signVoteOwned(priv, v.Clone())
}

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
	pVal, err := p.ValueDigest()
	if err != nil {
		return err
	}
	qVal, err := qc.ValueDigest()
	if err != nil {
		return err
	}
	res, err := consensuscore.TryVerifyProposalJustifyLink(
		p.ClusterID, string(p.QuorumMode), p.View, p.Height, pVal,
		string(qc.Phase), qc.ClusterID, string(qc.QuorumMode), qc.View, qc.Height, qVal,
	)
	return unitResult(res, err, ErrInvalidProposal)
}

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
	valDigest, err := hashValueHeader(v.ClusterID, v.QuorumMode, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidVote, err)
	}
	if verifiedJustify != nil && v.JustifyQC != nil && qcPtrEqual(v.JustifyQC, verifiedJustify) {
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

func qcPtrEqual(a, b *QuorumCertificate) bool { return qcPtrEqualDepth(a, b, 0) }

func qcPtrEqualDepth(a, b *QuorumCertificate, depth int) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil || depth > MaxJustifyChainDepth+1 {
		return false
	}
	if a.ClusterID != b.ClusterID || a.QuorumMode != b.QuorumMode || a.Phase != b.Phase ||
		a.View != b.View || a.Height != b.Height || a.PrevCommitHash != b.PrevCommitHash ||
		a.StateRoot != b.StateRoot || a.PayloadHash != b.PayloadHash || !a.TimestampUTC.Equal(b.TimestampUTC) ||
		a.JustifyView != b.JustifyView || a.JustifyQCHash != b.JustifyQCHash || len(a.Signatures) != len(b.Signatures) {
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
	in := consensuscore.JustifyLinkInput{
		Phase:         string(phase),
		ClusterId:     clusterID,
		QuorumMode:    string(mode),
		View:          view,
		Height:        height,
		ValDigest:     encodeDigestHex(valDigest),
		JustifyView:   justifyView,
		JustifyQcHash: justifyQCHash,
		Depth:         int64(depth),
		HasJustifyQc:  justifyQC != nil,
	}
	if justifyQC != nil {
		jVal, err := justifyQC.ValueDigest()
		if err != nil {
			return err
		}
		jHash, err := justifyQC.Hash()
		if err != nil {
			return err
		}
		in.JqcPhase = string(justifyQC.Phase)
		in.JqcClusterId = justifyQC.ClusterID
		in.JqcMode = string(justifyQC.QuorumMode)
		in.JqcView = justifyQC.View
		in.JqcHeight = justifyQC.Height
		in.JqcValDigest = jVal
		in.JqcHash = jHash
	}
	res, err := consensuscore.TryVerifyJustifyQcLink(in)
	return unitResult(res, err, ErrInvalidQuorumCert)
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
		if v.LockedQC.Phase != PhasePrepare || v.LockedQC.ClusterID != v.ClusterID || v.LockedQC.QuorumMode != v.QuorumMode ||
			v.LockedQC.Height != v.CommittedHeight+1 || v.LockedQC.PrevCommitHash != v.HeadCommitHash || v.LockedQC.View >= v.NewView {
			return fmt.Errorf("%w: locked_qc metadata/view invalid", ErrInvalidViewChange)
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
		} else if err := verifyVoteAfterSetValidated(set, v, verifiedJustify); err != nil {
			return QuorumCertificate{}, err
		}
		target, err := hashQCHeader(v.ClusterID, v.QuorumMode, v.Phase, v.View, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC, v.JustifyView, v.JustifyQCHash)
		if err != nil {
			return QuorumCertificate{}, err
		}
		if target != firstTarget {
			return QuorumCertificate{}, fmt.Errorf("%w: votes disagree on target digest", ErrProposalMismatch)
		}
		if _, dup := seen[v.VoterID]; dup {
			return QuorumCertificate{}, fmt.Errorf("%w: %q", ErrDuplicateSigner, v.VoterID)
		}
		seen[v.VoterID] = struct{}{}
		sigs = append(sigs, AuthoritySignature{AuthorityID: v.VoterID, Signature: slices.Clone(v.Signature)})
	}
	slices.SortFunc(sigs, func(a, b AuthoritySignature) int { return cmp.Compare(a.AuthorityID, b.AuthorityID) })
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

func VerifyQuorumCertificate(set AuthoritySet, qc QuorumCertificate) error {
	if err := set.Validate(); err != nil {
		return err
	}
	return verifyQuorumCertificateDepth(set, qc, 0)
}

func verifyQuorumCertificateDepth(set AuthoritySet, qc QuorumCertificate, depth int) error {
	if err := validateQCHeader(qc); err != nil {
		return err
	}
	valDigest, err := hashValueHeader(qc.ClusterID, qc.QuorumMode, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidQuorumCert, err)
	}
	if err := verifyJustifyQCLink(set, qc.Phase, qc.ClusterID, qc.QuorumMode, qc.View, qc.Height, valDigest, qc.JustifyView, qc.JustifyQCHash, qc.JustifyQC, depth); err != nil {
		return err
	}
	return verifyQCSignaturesValidatedSet(set, qc)
}

func verifyQCSignaturesValidatedSet(set AuthoritySet, qc QuorumCertificate) error {
	if len(qc.Signatures) > 512 {
		return fmt.Errorf("%w: too many signers", ErrDuplicateSigner)
	}
	signerIDs := make([]string, len(qc.Signatures))
	for i, s := range qc.Signatures {
		if len(s.AuthorityID) == 0 || len(s.AuthorityID) > MaxAuthorityIDLen {
			return fmt.Errorf("%w: %q", ErrUnknownAuthority, s.AuthorityID)
		}
		signerIDs[i] = s.AuthorityID
	}
	res, err := consensuscore.TryValidateQcSignersOrder(set.authorityIDs(), string(qc.QuorumMode), signerIDs)
	if err := unitResult(res, err, ErrInvalidQuorumCert); err != nil {
		return err
	}
	var msg [len(VoteDomain) + sha256.Size]byte
	copy(msg[:len(VoteDomain)], VoteDomain)
	for _, sig := range qc.Signatures {
		member, _ := set.memberByID(sig.AuthorityID)
		digest, err := voteTranscriptBytes(qc.ClusterID, qc.QuorumMode, qc.Phase, qc.View, qc.Height, qc.PrevCommitHash, qc.StateRoot, qc.PayloadHash, qc.TimestampUTC, qc.JustifyView, qc.JustifyQCHash, sig.AuthorityID)
		if err != nil {
			return err
		}
		copy(msg[len(VoteDomain):], digest[:])
		if len(sig.Signature) != ed25519.SignatureSize || !ed25519.Verify(member.PubKey, msg[:], sig.Signature) {
			return fmt.Errorf("%w: authority %q", ErrInvalidSignature, sig.AuthorityID)
		}
	}
	return nil
}

func VerifyEpochCommit(set AuthoritySet, commit EpochCommit) error {
	if err := set.Validate(); err != nil {
		return err
	}
	wantHash, err := ComputeCommitHash(commit)
	if err != nil {
		return err
	}
	prepVal, err := commit.PrepareQC.ValueDigest()
	if err != nil {
		return fmt.Errorf("%w: prepare_qc: %w", ErrInvalidEpochCommit, err)
	}
	commitVal, err := commit.ValueDigest()
	if err != nil {
		return err
	}
	res, err := consensuscore.TryVerifyEpochCommitMeta(consensuscore.EpochCommitMetaInput{
		ClusterId:          commit.ClusterID,
		QuorumMode:         string(commit.QuorumMode),
		View:               commit.View,
		Height:             commit.Height,
		PrevCommitHash:     commit.PrevCommitHash,
		CommitHash:         commit.CommitHash,
		ComputedCommitHash: wantHash,
		ValDigest:          commitVal,
		PrepPhase:          string(commit.PrepareQC.Phase),
		PrepView:           commit.PrepareQC.View,
		PrepValDigest:      prepVal,
	})
	if err := unitResult(res, err, ErrInvalidEpochCommit); err != nil {
		return err
	}
	if err := verifyQuorumCertificateDepth(set, commit.PrepareQC, 0); err != nil {
		return fmt.Errorf("%w: prepare_qc: %w", ErrInvalidEpochCommit, err)
	}
	commitQCView := commit.QC()
	commitQCView.JustifyQC = nil
	if err := validateQCHeader(commitQCView); err != nil {
		return err
	}
	return verifyQCSignaturesValidatedSet(set, commitQCView)
}

func VerifyEpochChain(set AuthoritySet, commits []EpochCommit) error {
	return VerifyEpochSubchain(set, GenesisPrevCommitHash, 1, commits)
}

func VerifyEpochSubchain(set AuthoritySet, anchorPrevHash string, startHeight uint64, commits []EpochCommit) error {
	if err := set.Validate(); err != nil {
		return err
	}
	if len(commits) == 0 {
		res, err := consensuscore.TryVerifyEpochSubchainMeta(anchorPrevHash, startHeight, false, "", "", 0, nil)
		return unitResult(res, err, ErrBrokenEpochChain)
	}
	for _, c := range commits {
		if err := VerifyEpochCommit(set, c); err != nil {
			return err
		}
	}
	curAnchor, curStart := anchorPrevHash, startHeight
	var hasPrevMeta bool
	var prevClusterID, prevMode string
	var prevView uint64
	for off := 0; off < len(commits); off += 1024 {
		end := min(off+1024, len(commits))
		chunk := commits[off:end]
		metas := make([]consensuscore.EpochCommitMetaInput, len(chunk))
		for i, c := range chunk {
			wantHash, err := ComputeCommitHash(c)
			if err != nil {
				return err
			}
			prepVal, err := c.PrepareQC.ValueDigest()
			if err != nil {
				return err
			}
			commitVal, err := c.ValueDigest()
			if err != nil {
				return err
			}
			metas[i] = consensuscore.EpochCommitMetaInput{
				ClusterId:          c.ClusterID,
				QuorumMode:         string(c.QuorumMode),
				View:               c.View,
				Height:             c.Height,
				PrevCommitHash:     c.PrevCommitHash,
				CommitHash:         c.CommitHash,
				ComputedCommitHash: wantHash,
				ValDigest:          commitVal,
				PrepPhase:          string(c.PrepareQC.Phase),
				PrepView:           c.PrepareQC.View,
				PrepValDigest:      prepVal,
			}
		}
		res, err := consensuscore.TryVerifyEpochSubchainMeta(curAnchor, curStart, hasPrevMeta, prevClusterID, prevMode, prevView, metas)
		if err := unitResult(res, err, ErrBrokenEpochChain); err != nil {
			return err
		}
		last := chunk[len(chunk)-1]
		curAnchor = last.CommitHash
		curStart = last.Height + 1
		hasPrevMeta = true
		prevClusterID = last.ClusterID
		prevMode = string(last.QuorumMode)
		prevView = last.View
	}
	return nil
}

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
	for _, qc := range []QuorumCertificate{a.PrepareQC, a.QC(), b.PrepareQC, b.QC()} {
		if _, err := det.ObserveQC(qc); err != nil {
			return nil, err
		}
	}
	return det.Evidence(), nil
}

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
	digA, _ := a.TargetDigest()
	digB, _ := b.TargetDigest()
	if digA == digB {
		return EquivocationEvidence{}, fmt.Errorf("%w: votes have identical target digest", ErrInvalidEquivocation)
	}
	va, vb := a.Clone(), b.Clone()
	if digA > digB {
		va, vb = vb, va
		digA, digB = digB, digA
	}
	proofSum, err := hashEquivocationPayload(EquivocationVote, va.ClusterID, va.VoterID, va.View, va.Height, digA, digB)
	if err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
	}
	proofHash := encodeDigestHex(proofSum)
	return EquivocationEvidence{
		Kind: EquivocationVote, ClusterID: va.ClusterID, AuthorityID: va.VoterID,
		View: va.View, Height: va.Height, VoteA: &va, VoteB: &vb, ProofHash: proofHash,
	}, nil
}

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
	valA, _ := commitVote.ValueDigest()
	valB, _ := conflictingVote.ValueDigest()
	if valA == valB {
		return EquivocationEvidence{}, fmt.Errorf("%w: votes agree on the same value", ErrInvalidEquivocation)
	}
	if conflictingVote.JustifyView > commitVote.View {
		return EquivocationEvidence{}, fmt.Errorf("%w: conflicting vote justified by higher view %d > %d (valid liveness unlock)", ErrInvalidEquivocation, conflictingVote.JustifyView, commitVote.View)
	}
	digA, _ := commitVote.TargetDigest()
	digB, _ := conflictingVote.TargetDigest()
	va, vb := commitVote.Clone(), conflictingVote.Clone()
	proofSum, err := hashEquivocationPayload(EquivocationLockViolation, vb.ClusterID, vb.VoterID, vb.View, vb.Height, digA, digB)
	if err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
	}
	proofHash := encodeDigestHex(proofSum)
	return EquivocationEvidence{
		Kind: EquivocationLockViolation, ClusterID: vb.ClusterID, AuthorityID: vb.VoterID,
		View: vb.View, Height: vb.Height, VoteA: &va, VoteB: &vb, ProofHash: proofHash,
	}, nil
}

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
	digA, _ := a.TargetDigest()
	digB, _ := b.TargetDigest()
	if digA == digB {
		return EquivocationEvidence{}, fmt.Errorf("%w: proposals have identical target digest", ErrInvalidEquivocation)
	}
	pa, pb := a.Clone(), b.Clone()
	if digA > digB {
		pa, pb = pb, pa
		digA, digB = digB, digA
	}
	proofSum, err := hashEquivocationPayload(EquivocationProposal, pa.ClusterID, pa.ProposerID, pa.View, pa.Height, digA, digB)
	if err != nil {
		return EquivocationEvidence{}, fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
	}
	proofHash := encodeDigestHex(proofSum)
	return EquivocationEvidence{
		Kind: EquivocationProposal, ClusterID: pa.ClusterID, AuthorityID: pa.ProposerID,
		View: pa.View, Height: pa.Height, ProposalA: &pa, ProposalB: &pb, ProofHash: proofHash,
	}, nil
}

func VerifyEquivocation(set AuthoritySet, ev EquivocationEvidence) error {
	if err := set.Validate(); err != nil {
		return err
	}
	in := consensuscore.EquivocationVerifyInput{
		Kind: string(ev.Kind), ClusterId: ev.ClusterID, AuthorityId: ev.AuthorityID,
		View: ev.View, Height: ev.Height, ProofHash: ev.ProofHash,
		HasVoteA: ev.VoteA != nil, HasVoteB: ev.VoteB != nil,
		HasPropA: ev.ProposalA != nil, HasPropB: ev.ProposalB != nil,
	}
	var digA, digB string
	orderedPair := ev.Kind == EquivocationLockViolation
	switch ev.Kind {
	case EquivocationVote, EquivocationLockViolation:
		if ev.VoteA == nil || ev.VoteB == nil {
			return fmt.Errorf("%w: missing votes", ErrInvalidEquivocation)
		}
		if err := VerifyVote(set, *ev.VoteA); err != nil {
			return fmt.Errorf("%w: vote_a: %v", ErrInvalidEquivocation, err)
		}
		if err := VerifyVote(set, *ev.VoteB); err != nil {
			return fmt.Errorf("%w: vote_b: %v", ErrInvalidEquivocation, err)
		}
		digA, _ = ev.VoteA.TargetDigest()
		digB, _ = ev.VoteB.TargetDigest()
		valA, _ := ev.VoteA.ValueDigest()
		valB, _ := ev.VoteB.ValueDigest()
		in.AClusterId, in.AActorId, in.APhase, in.AView, in.AHeight = ev.VoteA.ClusterID, ev.VoteA.VoterID, string(ev.VoteA.Phase), ev.VoteA.View, ev.VoteA.Height
		in.BClusterId, in.BActorId, in.BPhase, in.BView, in.BHeight = ev.VoteB.ClusterID, ev.VoteB.VoterID, string(ev.VoteB.Phase), ev.VoteB.View, ev.VoteB.Height
		in.ATargetDigest, in.BTargetDigest, in.AValDigest, in.BValDigest, in.BJustifyView = digA, digB, valA, valB, ev.VoteB.JustifyView
	case EquivocationProposal:
		if ev.ProposalA == nil || ev.ProposalB == nil {
			return fmt.Errorf("%w: missing proposals", ErrInvalidEquivocation)
		}
		if err := VerifyProposalSignature(set, *ev.ProposalA); err != nil {
			return fmt.Errorf("%w: proposal_a: %v", ErrInvalidEquivocation, err)
		}
		if err := VerifyProposalSignature(set, *ev.ProposalB); err != nil {
			return fmt.Errorf("%w: proposal_b: %v", ErrInvalidEquivocation, err)
		}
		digA, _ = ev.ProposalA.TargetDigest()
		digB, _ = ev.ProposalB.TargetDigest()
		in.AClusterId, in.AActorId, in.AView, in.AHeight, in.ATargetDigest = ev.ProposalA.ClusterID, ev.ProposalA.ProposerID, ev.ProposalA.View, ev.ProposalA.Height, digA
		in.BClusterId, in.BActorId, in.BView, in.BHeight, in.BTargetDigest = ev.ProposalB.ClusterID, ev.ProposalB.ProposerID, ev.ProposalB.View, ev.ProposalB.Height, digB
	}
	d1, d2 := digA, digB
	if !orderedPair && d1 > d2 {
		d1, d2 = d2, d1
	}
	expProof, err := hashEquivocationPayload(ev.Kind, ev.ClusterID, ev.AuthorityID, ev.View, ev.Height, d1, d2)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEquivocation, err)
	}
	in.ExpectedProofHash = encodeDigestHex(expProof)
	res, err := consensuscore.TryVerifyEquivocationMeta(in)
	return unitResult(res, err, ErrInvalidEquivocation)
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

func (d *EquivocationDetector) advanceCommittedHeightLocked(clusterID string, height uint64) {
	prev := d.committedHeight[clusterID]
	next, err := consensuscore.TryAdvanceCommittedWindow(d.heightWindow, prev, height)
	if err != nil || next == prev {
		return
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
		d.seenVotes = maps.Clone(d.seenVotes)
		d.votesByHeight = maps.Clone(d.votesByHeight)
		d.seenProposals = maps.Clone(d.seenProposals)
		d.byHeightIdx = maps.Clone(d.byHeightIdx)
		d.evictCount = 0
	}
}

func (d *EquivocationDetector) inWindowLocked(clusterID string, height uint64) bool {
	ok, err := consensuscore.TryHeightInWindow(d.heightWindow, d.committedHeight[clusterID], height)
	if err != nil {
		return true
	}
	return ok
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
		firstEv = ev
	}
	ev, err := d.observeVerifiedVoteLocked(v)
	if err != nil {
		return nil, err
	}
	if firstEv == nil {
		firstEv = ev
	}
	return firstEv, nil
}

func (d *EquivocationDetector) ObserveQC(qc QuorumCertificate) (*EquivocationEvidence, error) {
	if err := VerifyQuorumCertificate(d.authorities, qc); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.advanceCommittedHeightLocked(qc.ClusterID, qc.Height)
	return d.observeVerifiedQCChainLocked(qc, 0)
}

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
	commitQCView := QuorumCertificate{
		ClusterID: commit.ClusterID, QuorumMode: commit.QuorumMode, Phase: PhaseCommit,
		View: commit.View, Height: commit.Height, PrevCommitHash: commit.PrevCommitHash,
		StateRoot: commit.StateRoot, PayloadHash: commit.PayloadHash, TimestampUTC: normalizeTimeIfUTC(commit.TimestampUTC),
		JustifyView: commit.View, JustifyQCHash: prepHash, JustifyQC: &commit.PrepareQC, Signatures: commit.Signatures,
	}
	ev2, err := d.observeQCSignaturesOnlyLocked(commitQCView)
	if err != nil {
		return nil, err
	}
	if firstEv == nil {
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
		firstEv = ev
	}
	ev, err := d.observeQCSignaturesOnlyLocked(qc)
	if err != nil {
		return nil, err
	}
	if firstEv == nil {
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
			ClusterID: qc.ClusterID, QuorumMode: qc.QuorumMode, Phase: qc.Phase, View: qc.View, Height: qc.Height,
			PrevCommitHash: qc.PrevCommitHash, StateRoot: qc.StateRoot, PayloadHash: qc.PayloadHash, TimestampUTC: ts,
			JustifyView: qc.JustifyView, JustifyQCHash: qc.JustifyQCHash, JustifyQC: qc.JustifyQC,
			VoterID: sig.AuthorityID, Signature: sig.Signature,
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
		if firstEv == nil {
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
	valBytes, err := hashValueHeader(v.ClusterID, v.QuorumMode, v.Height, v.PrevCommitHash, v.StateRoot, v.PayloadHash, v.TimestampUTC)
	if err != nil {
		return nil, err
	}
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
	slot := voteSlotKey{clusterID: v.ClusterID, authorityID: v.VoterID, phase: v.Phase, view: v.View, height: v.Height}
	hKey := heightAuthorityKey{clusterID: v.ClusterID, authorityID: v.VoterID, height: v.Height}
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

	priors := d.votesByHeight[hKey]
	valHex := encodeDigestHex(valBytes)
	var lockEv *EquivocationEvidence
	for off := 0; off < len(priors); off += 1024 {
		end := min(off+1024, len(priors))
		chunk := priors[off:end]
		summaries := make([]consensuscore.ObservedVoteSummary, len(chunk))
		for i, p := range chunk {
			summaries[i] = consensuscore.ObservedVoteSummary{
				Index: int64(off + i), Phase: string(p.vote.Phase),
				View: p.vote.View, ValDigest: encodeDigestHex(p.val), JustifyView: p.vote.JustifyView,
			}
		}
		matches, err := consensuscore.TryDetectVoteLockConflicts(string(v.Phase), v.View, valHex, v.JustifyView, summaries)
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			priorVote := priors[m.Index].vote
			var ev EquivocationEvidence
			var err error
			if m.PriorIsCommit {
				ev, err = NewLockViolationEvidence(d.authorities, priorVote, v)
			} else {
				ev, err = NewLockViolationEvidence(d.authorities, v, priorVote)
			}
			if err == nil {
				d.recordEvidenceLocked(ev)
				if lockEv == nil {
					cloned := ev.Clone()
					lockEv = &cloned
				}
			}
		}
	}

	entry := observedVoteEntry{vote: cloneFn(), target: targetBytes, val: valBytes}
	b := d.bucketForHeightLocked(v.ClusterID, v.Height)
	d.seenVotes[slot] = entry
	b.votes = append(b.votes, slot)
	if _, hadAuth := d.votesByHeight[hKey]; !hadAuth {
		b.auths = append(b.auths, hKey)
	}
	d.votesByHeight[hKey] = append(d.votesByHeight[hKey], entry)
	return lockEv, nil
}

func (d *EquivocationDetector) ObserveProposal(p Proposal) (*EquivocationEvidence, error) {
	if err := VerifyProposalSignature(d.authorities, p); err != nil {
		return nil, err
	}
	target, err := p.targetDigestBytes()
	if err != nil {
		return nil, err
	}
	key := proposalSlotKey{clusterID: p.ClusterID, authorityID: p.ProposerID, view: p.View, height: p.Height}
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
			ClusterID: qc.ClusterID, QuorumMode: qc.QuorumMode, Phase: qc.Phase, View: qc.View, Height: qc.Height,
			PrevCommitHash: qc.PrevCommitHash, StateRoot: qc.StateRoot, PayloadHash: qc.PayloadHash, TimestampUTC: ts,
			JustifyView: qc.JustifyView, JustifyQCHash: qc.JustifyQCHash, JustifyQC: sharedJustify,
			VoterID: sig.AuthorityID, Signature: slices.Clone(sig.Signature),
		}
	}
	return out
}

func validateClusterID(id string) error {
	if len(id) > 1024 {
		return fmt.Errorf("%w: %q", ErrInvalidClusterID, id)
	}
	res, err := consensuscore.TryValidateClusterId(id)
	return unitResult(res, err, ErrInvalidClusterID)
}

func validateAuthorityID(id string) error {
	if len(id) > 1024 {
		return fmt.Errorf("%w: invalid authority ID %q", ErrInvalidAuthority, id)
	}
	res, err := consensuscore.TryValidateAuthorityId(id)
	return unitResult(res, err, ErrInvalidAuthority)
}

func validHexHash(s string) bool {
	if len(s) > 256 {
		return false
	}
	ok, err := consensuscore.TryValidHexHash(s)
	return err == nil && ok
}

func tsFlags(ts time.Time) (rfc3339 string, isZero, offsetNZ bool, year int64) {
	if ts.IsZero() {
		return "", true, false, 0
	}
	_, off := ts.Zone()
	return ts.UTC().Format(time.RFC3339Nano), false, off != 0, int64(ts.UTC().Year())
}

func validateTimestampUTC(ts time.Time) error {
	if ts.IsZero() {
		return fmt.Errorf("%w: zero timestamp", ErrInvalidTimestamp)
	}
	if _, offset := ts.Zone(); offset != 0 {
		return fmt.Errorf("%w: non-UTC offset %d", ErrInvalidTimestamp, offset)
	}
	if y := ts.UTC().Year(); y < 1 || y > 9999 {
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
	if !bytes.Equal(ed25519.NewKeyFromSeed(priv.Seed()), priv) {
		return fmt.Errorf("%w: corrupted Ed25519 private key", ErrInvalidSignature)
	}
	return nil
}

func validateCommitHeaderFields(clusterID string, mode QuorumMode, height uint64, prevHash, stateRoot, payloadHash string, ts time.Time) error {
	if len(clusterID) > 1024 || len(prevHash) > 256 || len(stateRoot) > 256 || len(payloadHash) > 256 {
		return ErrInvalidHash
	}
	tsStr, z, off, yr := tsFlags(ts)
	if len(tsStr) > 64 {
		return ErrInvalidTimestamp
	}
	res, err := consensuscore.TryValidateCommitHeaderFields(clusterID, string(mode), height, prevHash, stateRoot, payloadHash, z, off, yr)
	return unitResult(res, err, ErrInvalidHash)
}

func qcHeaderInput(qc QuorumCertificate) (consensuscore.QCHeaderInput, error) {
	if len(qc.ClusterID) > 1024 || len(qc.PrevCommitHash) > 256 || len(qc.StateRoot) > 256 || len(qc.PayloadHash) > 256 || len(qc.JustifyQCHash) > 256 {
		return consensuscore.QCHeaderInput{}, ErrInvalidQuorumCert
	}
	tsStr, z, off, yr := tsFlags(qc.TimestampUTC)
	return consensuscore.QCHeaderInput{
		ClusterId: qc.ClusterID, QuorumMode: string(qc.QuorumMode), Phase: string(qc.Phase),
		View: qc.View, Height: qc.Height, PrevCommitHash: qc.PrevCommitHash, StateRoot: qc.StateRoot,
		PayloadHash: qc.PayloadHash, TimestampRfc3339: tsStr, TsIsZero: z, TsOffsetNz: off, TsYear: yr,
		JustifyView: qc.JustifyView, JustifyQcHash: qc.JustifyQCHash,
	}, nil
}

func validateQCHeader(qc QuorumCertificate) error {
	in, err := qcHeaderInput(qc)
	if err != nil {
		return err
	}
	res, fErr := consensuscore.TryValidateQcHeader(in)
	return unitResult(res, fErr, ErrInvalidQuorumCert)
}

func validateProposalHeader(p Proposal) error {
	if len(p.ClusterID) > 1024 || len(p.ProposerID) > 1024 || len(p.PrevCommitHash) > 256 || len(p.StateRoot) > 256 || len(p.PayloadHash) > 256 {
		return ErrInvalidProposal
	}
	_, z, off, yr := tsFlags(p.TimestampUTC)
	in := consensuscore.ProposalHeaderInput{
		ClusterId: p.ClusterID, QuorumMode: string(p.QuorumMode), View: p.View, Height: p.Height,
		PrevCommitHash: p.PrevCommitHash, StateRoot: p.StateRoot, PayloadHash: p.PayloadHash,
		TsIsZero: z, TsOffsetNz: off, TsYear: yr, ProposerId: p.ProposerID, HasJustifyQc: p.JustifyQC != nil,
	}
	if p.JustifyQC != nil {
		jin, err := qcHeaderInput(*p.JustifyQC)
		if err != nil {
			return fmt.Errorf("%w: justify_qc: %v", ErrInvalidProposal, err)
		}
		in.JustifyQc = jin
	}
	res, fErr := consensuscore.TryValidateProposalHeader(in)
	return unitResult(res, fErr, ErrInvalidProposal)
}

func validateVoteHeader(v Vote) error {
	return validateVoteHeaderWithPresence(v, false)
}

func validateVoteHeaderWithPresence(v Vote, checkJustifyPresence bool) error {
	if len(v.ClusterID) > 1024 || len(v.VoterID) > 1024 || len(v.PrevCommitHash) > 256 || len(v.StateRoot) > 256 || len(v.PayloadHash) > 256 || len(v.JustifyQCHash) > 256 {
		return ErrInvalidVote
	}
	_, z, off, yr := tsFlags(v.TimestampUTC)
	in := consensuscore.VoteHeaderInput{
		ClusterId: v.ClusterID, QuorumMode: string(v.QuorumMode), Phase: string(v.Phase), View: v.View, Height: v.Height,
		PrevCommitHash: v.PrevCommitHash, StateRoot: v.StateRoot, PayloadHash: v.PayloadHash,
		TsIsZero: z, TsOffsetNz: off, TsYear: yr, JustifyView: v.JustifyView, JustifyQcHash: v.JustifyQCHash,
		HasJustifyQc: v.JustifyQC != nil, CheckJustifyPresence: checkJustifyPresence, VoterId: v.VoterID,
	}
	if v.JustifyQC != nil {
		jh, err := v.JustifyQC.Hash()
		if err != nil {
			return fmt.Errorf("%w: justify_qc: %v", ErrInvalidVote, err)
		}
		in.JustifyQcActualView = v.JustifyQC.View
		in.JustifyQcActualHash = jh
	}
	res, fErr := consensuscore.TryValidateVoteHeader(in)
	return unitResult(res, fErr, ErrInvalidVote)
}

func validateViewChangeHeader(v ViewChangeVote) error {
	if len(v.ClusterID) > 1024 || len(v.VoterID) > 1024 || len(v.HeadCommitHash) > 256 {
		return ErrInvalidViewChange
	}
	in := consensuscore.ViewChangeHeaderInput{
		ClusterId: v.ClusterID, QuorumMode: string(v.QuorumMode), NewView: v.NewView,
		CommittedHeight: v.CommittedHeight, HeadCommitHash: v.HeadCommitHash,
		HasLockedQc: v.LockedQC != nil, VoterId: v.VoterID,
	}
	if v.LockedQC != nil {
		lin, err := qcHeaderInput(*v.LockedQC)
		if err != nil {
			return fmt.Errorf("%w: locked_qc: %v", ErrInvalidViewChange, err)
		}
		in.LockedQc = lin
	}
	res, fErr := consensuscore.TryValidateViewChangeHeader(in)
	return unitResult(res, fErr, ErrInvalidViewChange)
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

// Keep domainTranscriptBytes used by consensus_test.go intact.
func domainTranscriptBytes(domain string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, len(domain)+sha256.Size)
	copy(msg[:len(domain)], domain)
	b := append(make([]byte, 0, len(domain)+len(raw)), domain...)
	b = append(b, raw...)
	sum := sha256.Sum256(b)
	copy(msg[len(domain):], sum[:])
	return msg, nil
}
