package nex

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/consensus"
	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

// QuorumMode selects the fault-tolerance quorum formula for an AuthorityCluster.
type QuorumMode = consensus.QuorumMode

// VotePhase identifies the two consensus phases (PhasePrepare lock and PhaseCommit finalization).
type VotePhase = consensus.VotePhase

const (
	// QuorumMajority enforces Raft crash-fault majority: floor(n/2) + 1.
	QuorumMajority = consensus.QuorumMajority
	// QuorumBFT enforces HotStuff-style Byzantine quorum: ceil((2n+1)/3) = n - floor((n-1)/3).
	QuorumBFT = consensus.QuorumBFT

	PhasePrepare = consensus.PhasePrepare
	PhaseCommit  = consensus.PhaseCommit

	ConsensusProposalDomain     = consensus.ProposalDomain
	ConsensusVoteDomain         = consensus.VoteDomain
	ConsensusCommitDomain       = consensus.CommitDomain
	ConsensusValueDomain        = consensus.ValueDomain
	ConsensusQCDomain           = consensus.QCDomain
	ConsensusViewChangeDomain   = consensus.ViewChangeDomain
	ConsensusEquivocationDomain = consensus.EquivocationDomain
	GenesisEpochPrevCommitHash  = consensus.GenesisPrevCommitHash

	authorityLogStoreVersion   = 1
	authorityLogStoreIDDomain  = "nexum/authority-log/store-id/v3\x00"
	authorityLogStateDomain    = "nexum/authority-log/state-root/v3\x00"
	authorityLogPayloadDomain  = "nexum/authority-log/payload/v3\x00"
	maxCheckpointEntriesPerLog = 1024
)

// Public type re-exports from internal/consensus.
type (
	AuthorityMember        = consensus.AuthorityMember
	AuthoritySet           = consensus.AuthoritySet
	AuthoritySignature     = consensus.AuthoritySignature
	AuthoritySigner        = consensus.AuthoritySigner
	ConsensusProposal      = consensus.Proposal
	ConsensusVote          = consensus.Vote
	ViewChangeVote         = consensus.ViewChangeVote
	QuorumCertificate      = consensus.QuorumCertificate
	EpochCommit            = consensus.EpochCommit
	EquivocationKind       = consensus.EquivocationKind
	EquivocationEvidence   = consensus.EquivocationEvidence
	EquivocationError      = consensus.EquivocationError
	EquivocationDetector   = consensus.EquivocationDetector
	AuthorityClusterConfig = consensus.ClusterConfig
)

const (
	EquivocationVote          = consensus.EquivocationVote
	EquivocationProposal      = consensus.EquivocationProposal
	EquivocationLockViolation = consensus.EquivocationLockViolation
)

// Consensus sentinel errors re-exported for callers of package nex.
var (
	ErrInvalidQuorumMode   = consensus.ErrInvalidQuorumMode
	ErrInvalidPhase        = consensus.ErrInvalidPhase
	ErrEmptyAuthoritySet   = consensus.ErrEmptyAuthoritySet
	ErrInvalidAuthority    = consensus.ErrInvalidAuthority
	ErrInvalidClusterID    = consensus.ErrInvalidClusterID
	ErrInvalidHash         = consensus.ErrInvalidHash
	ErrInvalidTimestamp    = consensus.ErrInvalidTimestamp
	ErrInvalidProposal     = consensus.ErrInvalidProposal
	ErrInvalidVote         = consensus.ErrInvalidVote
	ErrInvalidViewChange   = consensus.ErrInvalidViewChange
	ErrInvalidSignature    = consensus.ErrInvalidSignature
	ErrUnknownAuthority    = consensus.ErrUnknownAuthority
	ErrDuplicateSigner     = consensus.ErrDuplicateSigner
	ErrUnsortedSigners     = consensus.ErrUnsortedSigners
	ErrInsufficientQuorum  = consensus.ErrInsufficientQuorum
	ErrInvalidQuorumCert   = consensus.ErrInvalidQuorumCert
	ErrInvalidEpochCommit  = consensus.ErrInvalidEpochCommit
	ErrBrokenEpochChain    = consensus.ErrBrokenEpochChain
	ErrEmptyEpochChain     = consensus.ErrEmptyEpochChain
	ErrNotLeader           = consensus.ErrNotLeader
	ErrStaleView           = consensus.ErrStaleView
	ErrStaleHeight         = consensus.ErrStaleHeight
	ErrPrevCommitMismatch  = consensus.ErrPrevCommitMismatch
	ErrProposalMismatch    = consensus.ErrProposalMismatch
	ErrProposalConflict    = consensus.ErrProposalConflict
	ErrNoActiveProposal    = consensus.ErrNoActiveProposal
	ErrMissingPrepareQC    = consensus.ErrMissingPrepareQC
	ErrSafetyLockViolation = consensus.ErrSafetyLockViolation
	ErrEquivocation        = consensus.ErrEquivocation
	ErrInvalidEquivocation = consensus.ErrInvalidEquivocation

	ErrInvalidCheckpointPayload = errors.New("nex: invalid checkpoint payload")
	ErrCheckpointMismatch       = errors.New("nex: checkpoint payload or state root does not match epoch commit")
	ErrNilAuthorityCluster      = errors.New("nex: authority cluster is nil")
)

// NewAuthoritySet validates, clones, and canonically sorts consensus authorities by ID.
func NewAuthoritySet(members []AuthorityMember) (AuthoritySet, error) {
	return consensus.NewAuthoritySet(members)
}

// AuthorityMemberFromPublic converts a validated Nexum Public identity into an AuthorityMember
// keyed by its self-certifying Public.ID() and Ed25519 signing public key.
func AuthorityMemberFromPublic(p Public) (AuthorityMember, error) {
	if err := p.Validate(); err != nil {
		return AuthorityMember{}, fmt.Errorf("%w: %v", ErrInvalidAuthority, err)
	}
	return AuthorityMember{
		ID:     p.ID(),
		PubKey: ed25519.PublicKey(slices.Clone(p.Signing)),
	}, nil
}

// NewAuthoritySetFromPublics builds a canonical AuthoritySet from Nexum Public identities.
func NewAuthoritySetFromPublics(pubs []Public) (AuthoritySet, error) {
	if len(pubs) == 0 {
		return AuthoritySet{}, ErrEmptyAuthoritySet
	}
	members := make([]AuthorityMember, len(pubs))
	for i, p := range pubs {
		m, err := AuthorityMemberFromPublic(p)
		if err != nil {
			return AuthoritySet{}, err
		}
		members[i] = m
	}
	return consensus.NewAuthoritySet(members)
}

// SignersFromIdentities maps each validated Nexum Identity's Public.ID() to its Ed25519 signing key.
func SignersFromIdentities(ids []Identity) (map[string]ed25519.PrivateKey, error) {
	out := make(map[string]ed25519.PrivateKey, len(ids))
	for _, id := range ids {
		pub, err := id.Public()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAuthority, err)
		}
		pid := pub.ID()
		if _, dup := out[pid]; dup {
			return nil, fmt.Errorf("%w: duplicate identity %q", ErrInvalidAuthority, pid)
		}
		out[pid] = ed25519.PrivateKey(slices.Clone(id.Signing))
	}
	return out, nil
}

// QuorumSizeFor returns the quorum threshold for n authorities under mode.
func QuorumSizeFor(n int, mode QuorumMode) (int, error) {
	return consensus.QuorumSizeFor(n, mode)
}

// MaxFaultsFor returns the maximum tolerable faults f for n authorities under mode.
func MaxFaultsFor(n int, mode QuorumMode) (int, error) {
	return consensus.MaxFaultsFor(n, mode)
}

// NewAuthoritySigner initializes a per-authority voting state machine enforcing
// cross-view HotStuff/Raft SafeNode locking, monotonic view tracking, and LockedQC propagation.
func NewAuthoritySigner(cfg AuthorityClusterConfig, authorityID string, priv ed25519.PrivateKey) (*AuthoritySigner, error) {
	return consensus.NewAuthoritySigner(cfg, authorityID, priv)
}

// NewAuthoritySignerFromIdentity initializes an AuthoritySigner from a Nexum Identity.
func NewAuthoritySignerFromIdentity(cfg AuthorityClusterConfig, id Identity) (*AuthoritySigner, error) {
	pub, err := id.Public()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAuthority, err)
	}
	return consensus.NewAuthoritySigner(cfg, pub.ID(), ed25519.PrivateKey(slices.Clone(id.Signing)))
}

// NewEquivocationDetector creates a standalone EquivocationDetector bound to set.
func NewEquivocationDetector(set AuthoritySet) (*EquivocationDetector, error) {
	return consensus.NewEquivocationDetector(set)
}

// SignConsensusProposal signs a consensus proposal using priv over ProposalDomain.
func SignConsensusProposal(priv ed25519.PrivateKey, p ConsensusProposal) (ConsensusProposal, error) {
	return consensus.SignProposal(priv, p)
}

// SignConsensusVote signs a consensus vote using priv over VoteDomain.
func SignConsensusVote(priv ed25519.PrivateKey, v ConsensusVote) (ConsensusVote, error) {
	return consensus.SignVote(priv, v)
}

// NewConsensusVoteFromProposal creates and signs a PhasePrepare Vote matching proposal p.
func NewConsensusVoteFromProposal(voterID string, priv ed25519.PrivateKey, p ConsensusProposal) (ConsensusVote, error) {
	return consensus.NewVoteFromProposal(voterID, priv, p)
}

// NewConsensusCommitVote creates and signs a PhaseCommit Vote bound to a verified PrepareQC.
func NewConsensusCommitVote(voterID string, priv ed25519.PrivateKey, prepareQC QuorumCertificate) (ConsensusVote, error) {
	return consensus.NewCommitVoteFromPrepareQC(voterID, priv, prepareQC)
}

// SignViewChangeVote signs a quorum view-change vote (including any LockedQC) over ViewChangeDomain.
func SignViewChangeVote(priv ed25519.PrivateKey, v ViewChangeVote) (ViewChangeVote, error) {
	return consensus.SignViewChangeVote(priv, v)
}

// BuildQuorumCertificate verifies votes and assembles a canonical QuorumCertificate.
func BuildQuorumCertificate(set AuthoritySet, votes []ConsensusVote) (QuorumCertificate, error) {
	return consensus.BuildQuorumCertificate(set, votes)
}

// NewEpochCommit assembles a two-phase hash-chained EpochCommit from PrepareQC and CommitQC.
func NewEpochCommit(prepareQC, commitQC QuorumCertificate) (EpochCommit, error) {
	return consensus.NewEpochCommit(prepareQC, commitQC)
}

// VerifyQuorumCertificate performs pure offline verification of qc against set.
func VerifyQuorumCertificate(set AuthoritySet, qc QuorumCertificate) error {
	return consensus.VerifyQuorumCertificate(set, qc)
}

// VerifyEpochCommit performs pure offline verification of a single EpochCommit against set.
func VerifyEpochCommit(set AuthoritySet, commit EpochCommit) error {
	return consensus.VerifyEpochCommit(set, commit)
}

// VerifyEpochChain performs pure offline verification of a genesis-anchored EpochCommit chain.
func VerifyEpochChain(set AuthoritySet, commits []EpochCommit) error {
	return consensus.VerifyEpochChain(set, commits)
}

// VerifyEpochSubchain verifies a contiguous EpochCommit subchain anchored at (startHeight, anchorPrevHash).
func VerifyEpochSubchain(set AuthoritySet, anchorPrevHash string, startHeight uint64, commits []EpochCommit) error {
	return consensus.VerifyEpochSubchain(set, anchorPrevHash, startHeight, commits)
}

// VerifyEquivocation performs pure offline verification of a slashing EquivocationEvidence proof.
func VerifyEquivocation(set AuthoritySet, ev EquivocationEvidence) error {
	return consensus.VerifyEquivocation(set, ev)
}

// DetectConflictingCommits extracts offline-verifiable slashing proofs from two conflicting EpochCommits at the same height.
func DetectConflictingCommits(set AuthoritySet, a, b EpochCommit) ([]EquivocationEvidence, error) {
	return consensus.DetectConflictingCommits(set, a, b)
}

// AuthorityCluster is the exported Nexum v3 Tier-2 multi-authority consensus cluster
// supporting Raft Majority (floor(n/2)+1) and HotStuff-style BFT (ceil((2n+1)/3))
// quorum certification, leader view-change failover, and equivocation slashing proofs.
type AuthorityCluster struct {
	inner *consensus.Cluster
}

// NewAuthorityCluster constructs a new AuthorityCluster validated against cfg.
func NewAuthorityCluster(cfg AuthorityClusterConfig) (*AuthorityCluster, error) {
	inner, err := consensus.NewCluster(cfg)
	if err != nil {
		return nil, err
	}
	return &AuthorityCluster{inner: inner}, nil
}

func (c *AuthorityCluster) ensure() error {
	if c == nil || c.inner == nil {
		return ErrNilAuthorityCluster
	}
	return nil
}

func (c *AuthorityCluster) ClusterID() string {
	if c.ensure() != nil {
		return ""
	}
	return c.inner.ClusterID()
}

func (c *AuthorityCluster) Mode() QuorumMode {
	if c.ensure() != nil {
		return ""
	}
	return c.inner.Mode()
}

func (c *AuthorityCluster) Authorities() AuthoritySet {
	if c.ensure() != nil {
		return AuthoritySet{}
	}
	return c.inner.Authorities()
}

func (c *AuthorityCluster) QuorumSize() int {
	if c.ensure() != nil {
		return 0
	}
	return c.inner.QuorumSize()
}

func (c *AuthorityCluster) MaxFaults() int {
	if c.ensure() != nil {
		return 0
	}
	return c.inner.MaxFaults()
}

func (c *AuthorityCluster) View() uint64 {
	if c.ensure() != nil {
		return 0
	}
	return c.inner.View()
}

func (c *AuthorityCluster) Height() uint64 {
	if c.ensure() != nil {
		return 0
	}
	return c.inner.Height()
}

func (c *AuthorityCluster) HeadHash() string {
	if c.ensure() != nil {
		return ""
	}
	return c.inner.HeadHash()
}

func (c *AuthorityCluster) Leader() AuthorityMember {
	if c.ensure() != nil {
		return AuthorityMember{}
	}
	return c.inner.Leader()
}

func (c *AuthorityCluster) LockedQC() (QuorumCertificate, bool) {
	if c.ensure() != nil {
		return QuorumCertificate{}, false
	}
	return c.inner.LockedQC()
}

func (c *AuthorityCluster) CommittedQC() (QuorumCertificate, bool) {
	if c.ensure() != nil {
		return QuorumCertificate{}, false
	}
	return c.inner.CommittedQC()
}

func (c *AuthorityCluster) PendingProposal() (ConsensusProposal, bool) {
	if c.ensure() != nil {
		return ConsensusProposal{}, false
	}
	return c.inner.PendingProposal()
}

func (c *AuthorityCluster) PendingPrepareQC() (QuorumCertificate, bool) {
	if c.ensure() != nil {
		return QuorumCertificate{}, false
	}
	return c.inner.PendingPrepareQC()
}

func (c *AuthorityCluster) PendingPrepareVoteCount() int {
	if c.ensure() != nil {
		return 0
	}
	return c.inner.PendingPrepareVoteCount()
}

func (c *AuthorityCluster) PendingCommitVoteCount() int {
	if c.ensure() != nil {
		return 0
	}
	return c.inner.PendingCommitVoteCount()
}

func (c *AuthorityCluster) PendingVoteCount() int {
	if c.ensure() != nil {
		return 0
	}
	return c.inner.PendingVoteCount()
}

func (c *AuthorityCluster) Commits() []EpochCommit {
	if c.ensure() != nil {
		return nil
	}
	return c.inner.Commits()
}

func (c *AuthorityCluster) LatestCommit() (EpochCommit, bool) {
	if c.ensure() != nil {
		return EpochCommit{}, false
	}
	return c.inner.LatestCommit()
}

func (c *AuthorityCluster) CommitAt(height uint64) (EpochCommit, bool) {
	if c.ensure() != nil {
		return EpochCommit{}, false
	}
	return c.inner.CommitAt(height)
}

func (c *AuthorityCluster) Equivocations() []EquivocationEvidence {
	if c.ensure() != nil {
		return nil
	}
	return c.inner.Equivocations()
}

func (c *AuthorityCluster) VerifyLog() error {
	if err := c.ensure(); err != nil {
		return err
	}
	return c.inner.VerifyLog()
}

func (c *AuthorityCluster) NextProposal(stateRoot, payloadHash string, ts time.Time) (ConsensusProposal, error) {
	if err := c.ensure(); err != nil {
		return ConsensusProposal{}, err
	}
	return c.inner.NextProposal(stateRoot, payloadHash, ts)
}

func (c *AuthorityCluster) NextLockedProposal() (ConsensusProposal, error) {
	if err := c.ensure(); err != nil {
		return ConsensusProposal{}, err
	}
	return c.inner.NextLockedProposal()
}

func (c *AuthorityCluster) SubmitProposal(p ConsensusProposal) error {
	if err := c.ensure(); err != nil {
		return err
	}
	return c.inner.SubmitProposal(p)
}

func (c *AuthorityCluster) SubmitPrepareQC(qc QuorumCertificate) error {
	if err := c.ensure(); err != nil {
		return err
	}
	return c.inner.SubmitPrepareQC(qc)
}

func (c *AuthorityCluster) SubmitVote(v ConsensusVote) (*EpochCommit, error) {
	if err := c.ensure(); err != nil {
		return nil, err
	}
	return c.inner.SubmitVote(v)
}

func (c *AuthorityCluster) AdvanceView(newView uint64) (AuthorityMember, error) {
	if err := c.ensure(); err != nil {
		return AuthorityMember{}, err
	}
	return c.inner.AdvanceView(newView)
}

func (c *AuthorityCluster) AdvanceViewWithQuorum(newView uint64, votes []ViewChangeVote) (AuthorityMember, error) {
	if err := c.ensure(); err != nil {
		return AuthorityMember{}, err
	}
	return c.inner.AdvanceViewWithQuorum(newView, votes)
}

func (c *AuthorityCluster) ApplyEpochCommit(commit EpochCommit) error {
	if err := c.ensure(); err != nil {
		return err
	}
	return c.inner.ApplyEpochCommit(commit)
}

func (c *AuthorityCluster) PrepareCommitWithSigners(signers map[string]ed25519.PrivateKey, stateRoot, payloadHash string, ts time.Time) (EpochCommit, error) {
	if err := c.ensure(); err != nil {
		return EpochCommit{}, err
	}
	return c.inner.PrepareCommitWithSigners(signers, stateRoot, payloadHash, ts)
}

func (c *AuthorityCluster) CommitWithSigners(signers map[string]ed25519.PrivateKey, stateRoot, payloadHash string, ts time.Time) (EpochCommit, error) {
	if err := c.ensure(); err != nil {
		return EpochCommit{}, err
	}
	return c.inner.CommitWithSigners(signers, stateRoot, payloadHash, ts)
}

// CheckpointDomain identifies the Nexum state machine anchored by a checkpoint entry.
type CheckpointDomain string

const (
	CheckpointProtocol CheckpointDomain = "protocol"
	CheckpointAccord   CheckpointDomain = "accord"
	CheckpointGoal     CheckpointDomain = "goal"
	CheckpointBundle   CheckpointDomain = "bundle"
)

func (d CheckpointDomain) validEntryDomain() bool {
	s := string(d)
	ok, err := nexw5.TryValidCheckpointEntryDomain(boundedUTF8Sample(s, 32, utf8.ValidString(s)))
	return len(s) <= 32 && err == nil && ok
}

func (d CheckpointDomain) validPayloadDomain() bool {
	s := string(d)
	ok, err := nexw5.TryValidCheckpointPayloadDomain(boundedUTF8Sample(s, 32, utf8.ValidString(s)))
	return len(s) <= 32 && err == nil && ok
}

// StateRootEntry anchors one Nexum Protocol, Accord, or Goal object ID to its cryptographic Head.
type StateRootEntry struct {
	Domain   CheckpointDomain `json:"domain"`
	ObjectID string           `json:"object_id"`
	Head     string           `json:"head"`
}

// CheckpointPayload describes the Nexum checkpoint heads committed in one consensus epoch.
type CheckpointPayload struct {
	Domain      CheckpointDomain `json:"domain"`
	Entries     []StateRootEntry `json:"entries"`
	SummaryHash string           `json:"summary_hash,omitempty"`
}

// Clone returns a deep copy of p.
func (p CheckpointPayload) Clone() CheckpointPayload {
	return CheckpointPayload{
		Domain:      p.Domain,
		Entries:     slices.Clone(p.Entries),
		SummaryHash: p.SummaryHash,
	}
}

// CertifiedCheckpoint binds a canonical Nexum CheckpointPayload to its quorum-certified EpochCommit.
type CertifiedCheckpoint struct {
	Payload CheckpointPayload `json:"payload"`
	Commit  EpochCommit       `json:"commit"`
}

// Clone returns a deep copy of c.
func (c CertifiedCheckpoint) Clone() CertifiedCheckpoint {
	return CertifiedCheckpoint{
		Payload: c.Payload.Clone(),
		Commit:  c.Commit.Clone(),
	}
}

const authorityLogWALMagic = "NXWL"

const authorityLogWALExt = ".wal"

var emptyStateRoot = encodeDigestHex(sha256.Sum256([]byte(authorityLogStateDomain + "[]")))

type storedAuthorityLog struct {
	Version          int                   `json:"version"`
	ClusterID        string                `json:"cluster_id"`
	Mode             QuorumMode            `json:"mode"`
	AuthoritySetHash string                `json:"authority_set_hash"`
	Checkpoints      []CertifiedCheckpoint `json:"checkpoints"`
}

// ComputeCheckpointPayloadHash validates, canonicalizes (sorted entries), and hashes payload.
func ComputeCheckpointPayloadHash(payload CheckpointPayload) (string, CheckpointPayload, error) {
	canon, err := canonicalizeCheckpointPayload(payload)
	if err != nil {
		return "", CheckpointPayload{}, err
	}
	var stack [512]byte
	need := len(authorityLogPayloadDomain) + 64 + len(canon.Entries)*192 + len(canon.SummaryHash)
	var buf []byte
	if need <= len(stack) {
		buf = stack[:0]
	} else {
		buf = make([]byte, 0, need)
	}
	buf = append(buf, authorityLogPayloadDomain...)
	buf = appendCheckpointPayloadJSON(buf, canon)
	sum := sha256.Sum256(buf)
	return encodeDigestHex(sum), canon, nil
}

func fromNexw5StateRootEntries(src []nexw5.StateRootEntrySpec) []StateRootEntry {
	out := make([]StateRootEntry, len(src))
	for i, e := range src {
		out[i] = StateRootEntry{Domain: CheckpointDomain(e.Domain), ObjectID: e.ObjectId, Head: e.Head}
	}
	return out
}

// ComputeCumulativeStateRoot computes the deterministic cumulative state root hash
// over sorted (Domain, ObjectID -> Head) Nexum checkpoint anchors.
func ComputeCumulativeStateRoot(entries []StateRootEntry) (string, error) {
	if len(entries) == 0 {
		return emptyStateRoot, nil
	}
	if len(entries) <= maxCheckpointEntriesPerLog {
		res, err := nexw5.TryCanonicalizeStateRootEntries(toNexw5StateRootEntries(entries))
		if err != nil {
			return "", ErrInvalidCheckpointPayload
		}
		if !res.Ok {
			if res.Code == 7 {
				dup := res.SortedEntries[res.FailIndex]
				return "", fmt.Errorf("%w: duplicate state root entry (%s, %s)", ErrInvalidCheckpointPayload, dup.Domain, dup.ObjectId)
			}
			return "", ErrInvalidCheckpointPayload
		}
		return hashSortedStateRootEntries(nil, fromNexw5StateRootEntries(res.SortedEntries)), nil
	}
	sorted := slices.Clone(entries)
	for _, e := range sorted {
		if !e.Domain.validEntryDomain() || !validStateRootHex(e.ObjectID) || !validStateRootHex(e.Head) {
			return "", ErrInvalidCheckpointPayload
		}
	}
	if !stateRootEntriesStrictlySorted(sorted) {
		slices.SortFunc(sorted, compareStateRootEntries)
		for i := 1; i < len(sorted); i++ {
			if sorted[i-1].Domain == sorted[i].Domain && sorted[i-1].ObjectID == sorted[i].ObjectID {
				return "", fmt.Errorf("%w: duplicate state root entry (%s, %s)", ErrInvalidCheckpointPayload, sorted[i].Domain, sorted[i].ObjectID)
			}
		}
	}
	return hashSortedStateRootEntries(nil, sorted), nil
}

// VerifyReplicatedCheckpoints performs pure offline verification of a genesis-anchored
// CertifiedCheckpoint chain against set: every EpochCommit must pass VerifyEpochChain,
// every PayloadHash must match its CheckpointPayload, and every StateRoot must match
// the deterministic cumulative replay of all Protocol/Accord/Goal heads up to that height.
func VerifyReplicatedCheckpoints(set AuthoritySet, checkpoints []CertifiedCheckpoint) error {
	if err := set.Validate(); err != nil {
		return err
	}
	if len(checkpoints) == 0 {
		return ErrEmptyEpochChain
	}
	commits := make([]EpochCommit, len(checkpoints))
	for i, cp := range checkpoints {
		commits[i] = cp.Commit
	}
	if err := VerifyEpochChain(set, commits); err != nil {
		return err
	}
	curRoots := make([]StateRootEntry, 0, len(checkpoints))
	nextRoots := make([]StateRootEntry, 0, len(checkpoints))
	var stateRootBuf []byte
	for i, cp := range checkpoints {
		payloadHash, canon, err := ComputeCheckpointPayloadHash(cp.Payload)
		if err != nil {
			return fmt.Errorf("%w: height %d: %v", ErrCheckpointMismatch, cp.Commit.Height, err)
		}
		if payloadHash != cp.Commit.PayloadHash {
			return fmt.Errorf("%w: height %d payload hash mismatch", ErrCheckpointMismatch, cp.Commit.Height)
		}
		nextRoots = mergeSortedStateRoots(nextRoots, curRoots, canon.Entries)
		wantStateRoot := hashSortedStateRootEntries(&stateRootBuf, nextRoots)
		if wantStateRoot != cp.Commit.StateRoot {
			return fmt.Errorf("%w: height %d state root mismatch (index %d)", ErrCheckpointMismatch, cp.Commit.Height, i)
		}
		curRoots, nextRoots = nextRoots, curRoots[:0]
	}
	return nil
}

// ReplicatedAuthorityLog wraps an AuthorityCluster to attach quorum-certified,
// hash-chained EpochCommit proofs to Nexum Protocol, Accord, and Goal checkpoint commits.
// It operates either purely in memory (NewReplicatedAuthorityLog) or backed by Nexum's
// AES-256-GCM authenticated encrypted local store (OpenReplicatedAuthorityLog).
type ReplicatedAuthorityLog struct {
	mu               sync.RWMutex
	cluster          *AuthorityCluster
	authoritySetHash string
	sortedRoots      []StateRootEntry
	scratchRoots     []StateRootEntry
	stateRootBuf     []byte
	walAADBuf        []byte
	cachedStateRoot  string
	entries          []CertifiedCheckpoint

	store         *Store
	storeID       string
	basePersisted bool
	baseCount     int
	walCreated    bool
}

// NewReplicatedAuthorityLog creates an in-memory ReplicatedAuthorityLog bound to a fresh
// height-0 AuthorityCluster.
func NewReplicatedAuthorityLog(cluster *AuthorityCluster) (*ReplicatedAuthorityLog, error) {
	if err := cluster.ensure(); err != nil {
		return nil, err
	}
	if cluster.Height() != 0 {
		return nil, fmt.Errorf("%w: cluster must start at height 0 (got %d)", ErrCheckpointMismatch, cluster.Height())
	}
	setHash, err := cluster.Authorities().Hash()
	if err != nil {
		return nil, err
	}
	return &ReplicatedAuthorityLog{
		cluster:          cluster,
		authoritySetHash: setHash,
		cachedStateRoot:  emptyStateRoot,
	}, nil
}

// OpenReplicatedAuthorityLog opens or creates a private (0700) AES-256-GCM encrypted
// ReplicatedAuthorityLog backed by Nexum's authenticated Store. If an existing log is
// present on disk, its full EpochCommit chain and cumulative state roots are verified
// offline before returning.
func OpenReplicatedAuthorityLog(dir string, key []byte, cfg AuthorityClusterConfig) (*ReplicatedAuthorityLog, error) {
	cluster, err := NewAuthorityCluster(cfg)
	if err != nil {
		return nil, err
	}
	setHash, err := cluster.Authorities().Hash()
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(dir, key)
	if err != nil {
		return nil, err
	}
	storeID := deriveAuthorityLogStoreID(cfg.ClusterID, setHash)
	log := &ReplicatedAuthorityLog{
		cluster:          cluster,
		authoritySetHash: setHash,
		cachedStateRoot:  emptyStateRoot,
		store:            store,
		storeID:          storeID,
	}
	err = store.withLocked(storeID, func(tx checkpointTx) error {
		exists, err := tx.exists(storeID)
		if err != nil {
			return err
		}
		walPath := authorityLogWALPath(store, storeID)
		if !exists {
			if walPath != "" {
				if _, statErr := os.Lstat(walPath); statErr == nil || !errors.Is(statErr, os.ErrNotExist) {
					return ErrCorruptStore
				}
			}
			return nil
		}
		plain, _, err := store.readEncryptedWithMeta(tx, storeID)
		if err != nil {
			return err
		}
		var rec storedAuthorityLog
		if json.Unmarshal(plain, &rec) != nil ||
			rec.Version != authorityLogStoreVersion ||
			rec.ClusterID != cfg.ClusterID ||
			rec.Mode != cfg.Mode ||
			rec.AuthoritySetHash != setHash {
			return ErrCorruptStore
		}
		log.basePersisted = true
		log.baseCount = len(rec.Checkpoints)

		checkpoints := rec.Checkpoints
		if walPath != "" {
			walEntries, hasWAL, err := readAuthorityWALFrames(store, storeID, walPath, uint64(len(checkpoints)))
			if err != nil {
				return err
			}
			log.walCreated = hasWAL
			if len(walEntries) > 0 {
				checkpoints = append(checkpoints, walEntries...)
			}
		}

		if len(checkpoints) > 0 {
			if err := VerifyReplicatedCheckpoints(cfg.Authorities, checkpoints); err != nil {
				return fmt.Errorf("%w: %v", ErrCorruptStore, err)
			}
			log.entries = make([]CertifiedCheckpoint, 0, len(checkpoints))
			curRoots := make([]StateRootEntry, 0, len(checkpoints))
			nextRoots := make([]StateRootEntry, 0, len(checkpoints))
			for _, cp := range checkpoints {
				if err := log.cluster.ApplyEpochCommit(cp.Commit); err != nil {
					return fmt.Errorf("%w: %v", ErrCorruptStore, err)
				}
				updates := cp.Payload.Entries
				if !stateRootEntriesStrictlySorted(updates) {
					canon, err := canonicalizeCheckpointPayload(cp.Payload)
					if err != nil {
						return fmt.Errorf("%w: %v", ErrCorruptStore, err)
					}
					updates = canon.Entries
				}
				nextRoots = mergeSortedStateRoots(nextRoots, curRoots, updates)
				curRoots, nextRoots = nextRoots, curRoots[:0]
				log.entries = append(log.entries, cp.Clone())
			}
			clear(nextRoots)
			log.sortedRoots = curRoots
			log.scratchRoots = nextRoots[:0]
			log.cachedStateRoot = hashSortedStateRootEntries(&log.stateRootBuf, log.sortedRoots)
		}
		if err := store.syncDir(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return log, nil
}

func (l *ReplicatedAuthorityLog) ensure() error {
	if l == nil || l.cluster == nil {
		return ErrNilAuthorityCluster
	}
	return nil
}

// Cluster returns the underlying AuthorityCluster.
func (l *ReplicatedAuthorityLog) Cluster() *AuthorityCluster {
	if l == nil {
		return nil
	}
	return l.cluster
}

// StateRoot returns the current deterministic cumulative SHA-256 state root across all
// anchored Protocol, Accord, and Goal checkpoints.
func (l *ReplicatedAuthorityLog) StateRoot() string {
	if l.ensure() != nil {
		return ""
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.cachedStateRoot
}

// ObjectHead returns the latest quorum-certified Head anchored for (domain, objectID).
func (l *ReplicatedAuthorityLog) ObjectHead(domain CheckpointDomain, objectID string) (string, bool) {
	if l.ensure() != nil {
		return "", false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	idx, found := slices.BinarySearchFunc(l.sortedRoots, StateRootEntry{Domain: domain, ObjectID: objectID}, compareStateRootEntries)
	if !found {
		return "", false
	}
	return l.sortedRoots[idx].Head, true
}

// Checkpoints returns a deep-cloned slice of all certified checkpoints in height order.
func (l *ReplicatedAuthorityLog) Checkpoints() []CertifiedCheckpoint {
	if l.ensure() != nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if len(l.entries) == 0 {
		return nil
	}
	out := make([]CertifiedCheckpoint, len(l.entries))
	for i, cp := range l.entries {
		out[i] = cp.Clone()
	}
	return out
}

// LatestCheckpoint returns the latest CertifiedCheckpoint, if any.
func (l *ReplicatedAuthorityLog) LatestCheckpoint() (CertifiedCheckpoint, bool) {
	if l.ensure() != nil {
		return CertifiedCheckpoint{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if len(l.entries) == 0 {
		return CertifiedCheckpoint{}, false
	}
	return l.entries[len(l.entries)-1].Clone(), true
}

// Verify performs pure offline verification of all checkpoints in this log.
func (l *ReplicatedAuthorityLog) Verify() error {
	if err := l.ensure(); err != nil {
		return err
	}
	cps := l.Checkpoints()
	if len(cps) == 0 {
		return nil
	}
	return VerifyReplicatedCheckpoints(l.cluster.Authorities(), cps)
}

// CommitCheckpoint atomically computes the next cumulative StateRoot and PayloadHash
// for payload, collects quorum consensus signatures from signers, durably persists
// the checkpoint if disk-backed, and appends the certified EpochCommit.
// Safe for concurrent calls from multiple goroutines.
func (l *ReplicatedAuthorityLog) CommitCheckpoint(payload CheckpointPayload, signers map[string]ed25519.PrivateKey, ts time.Time) (CertifiedCheckpoint, error) {
	if err := l.ensure(); err != nil {
		return CertifiedCheckpoint{}, err
	}
	payloadHash, canon, err := ComputeCheckpointPayloadHash(payload)
	if err != nil {
		return CertifiedCheckpoint{}, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if uint64(len(l.entries)) != l.cluster.Height() {
		return CertifiedCheckpoint{}, fmt.Errorf("%w: log length %d diverges from cluster height %d", ErrCheckpointMismatch, len(l.entries), l.cluster.Height())
	}

	nextRoots := mergeSortedStateRoots(l.scratchRoots, l.sortedRoots, canon.Entries)
	nextStateRoot := hashSortedStateRootEntries(&l.stateRootBuf, nextRoots)

	commit, err := l.cluster.PrepareCommitWithSigners(signers, nextStateRoot, payloadHash, ts)
	if err != nil {
		clear(nextRoots)
		l.scratchRoots = nextRoots[:0]
		return CertifiedCheckpoint{}, err
	}
	cp := CertifiedCheckpoint{
		Payload: canon,
		Commit:  commit,
	}
	if err := l.persistAppendLocked(cp); err != nil {
		clear(nextRoots)
		l.scratchRoots = nextRoots[:0]
		return CertifiedCheckpoint{}, err
	}
	if err := l.cluster.ApplyEpochCommit(commit); err != nil {
		clear(nextRoots)
		l.scratchRoots = nextRoots[:0]
		return CertifiedCheckpoint{}, err
	}
	oldRoots := l.sortedRoots
	l.sortedRoots = nextRoots
	clear(oldRoots)
	l.scratchRoots = oldRoots[:0]
	l.cachedStateRoot = nextStateRoot
	l.entries = append(l.entries, cp)
	return cp.Clone(), nil
}

// ApplyCertifiedCheckpoint verifies an externally produced CertifiedCheckpoint against
// the local cumulative state and AuthoritySet, durably persists it if disk-backed,
// and advances the local cluster and state roots.
func (l *ReplicatedAuthorityLog) ApplyCertifiedCheckpoint(cp CertifiedCheckpoint) error {
	if err := l.ensure(); err != nil {
		return err
	}
	payloadHash, canon, err := ComputeCheckpointPayloadHash(cp.Payload)
	if err != nil {
		return err
	}
	if err := VerifyEpochCommit(l.cluster.Authorities(), cp.Commit); err != nil {
		return err
	}
	if cp.Commit.PayloadHash != payloadHash {
		return fmt.Errorf("%w: commit payload_hash does not match payload", ErrCheckpointMismatch)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	var lastView uint64
	if len(l.entries) > 0 {
		lastView = l.entries[len(l.entries)-1].Commit.View
	}
	progCode, err := nexw5.TryCheckCertifiedCheckpointProgression(nexw5.CertifiedCheckpointProgressionReq{
		LogLen: uint64(len(l.entries)), ClusterHeight: l.cluster.Height(), CommitHeight: cp.Commit.Height,
		PrevHashMatches: cp.Commit.PrevCommitHash == l.cluster.HeadHash(), HasLastEntry: len(l.entries) > 0,
		CommitView: cp.Commit.View, LastView: lastView,
	})
	if err != nil {
		return fmt.Errorf("%w: checkpoint progression validation failed", ErrCheckpointMismatch)
	}
	switch progCode {
	case 1:
		return fmt.Errorf("%w: log length %d diverges from cluster height %d", ErrCheckpointMismatch, len(l.entries), l.cluster.Height())
	case 2:
		return fmt.Errorf("%w: checkpoint height %d != expected %d", ErrStaleHeight, cp.Commit.Height, l.cluster.Height()+1)
	case 3:
		return fmt.Errorf("%w: prev_commit_hash mismatch", ErrPrevCommitMismatch)
	case 4:
		return fmt.Errorf("%w: commit view %d < last committed view %d", ErrStaleView, cp.Commit.View, lastView)
	}

	nextRoots := mergeSortedStateRoots(l.scratchRoots, l.sortedRoots, canon.Entries)
	nextStateRoot := hashSortedStateRootEntries(&l.stateRootBuf, nextRoots)
	if cp.Commit.StateRoot != nextStateRoot {
		clear(nextRoots)
		l.scratchRoots = nextRoots[:0]
		return fmt.Errorf("%w: commit state_root does not match cumulative state root", ErrCheckpointMismatch)
	}

	normalized := CertifiedCheckpoint{
		Payload: canon,
		Commit:  cp.Commit.Clone(),
	}
	if err := l.persistAppendLocked(normalized); err != nil {
		clear(nextRoots)
		l.scratchRoots = nextRoots[:0]
		return err
	}
	if err := l.cluster.ApplyEpochCommit(normalized.Commit); err != nil {
		clear(nextRoots)
		l.scratchRoots = nextRoots[:0]
		return err
	}
	oldRoots := l.sortedRoots
	l.sortedRoots = nextRoots
	clear(oldRoots)
	l.scratchRoots = oldRoots[:0]
	l.cachedStateRoot = nextStateRoot
	l.entries = append(l.entries, normalized)
	return nil
}

// CommitProtocolV3Index anchors a Nexum ProtocolV3DerivedIndex (ProtocolID -> active/terminal Head)
// with a quorum-certified EpochCommit.
func (l *ReplicatedAuthorityLog) CommitProtocolV3Index(idx ProtocolV3DerivedIndex, signers map[string]ed25519.PrivateKey, ts time.Time) (CertifiedCheckpoint, error) {
	if !validAccordID(idx.ProtocolID) {
		return CertifiedCheckpoint{}, ErrInvalidCheckpointPayload
	}
	head := idx.TerminalHead
	if sel, err := nexw5.TrySelectProtocolV3AnchorHead(boundedUTF8Sample(idx.TerminalHead, 64, true), boundedUTF8Sample(idx.TranscriptDigest, 64, true), boundedUTF8Sample(idx.SpecDigest, 64, true)); err == nil && len(idx.TerminalHead) <= 64 && len(idx.TranscriptDigest) <= 64 && len(idx.SpecDigest) <= 64 {
		head = sel
	} else if head == "" {
		head = idx.TranscriptDigest
		if head == "" {
			head = idx.SpecDigest
		}
	}
	return l.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointProtocol,
		Entries: []StateRootEntry{
			{Domain: CheckpointProtocol, ObjectID: AnchorObjectID(CheckpointProtocol, idx.ProtocolID), Head: head},
		},
	}, signers, ts)
}

// CommitAccordV3Index anchors a Nexum AccordV3DerivedIndex (AccordID -> Head)
// with a quorum-certified EpochCommit.
func (l *ReplicatedAuthorityLog) CommitAccordV3Index(idx AccordV3DerivedIndex, signers map[string]ed25519.PrivateKey, ts time.Time) (CertifiedCheckpoint, error) {
	if !validAccordID(idx.AccordID) {
		return CertifiedCheckpoint{}, ErrInvalidCheckpointPayload
	}
	return l.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointAccord,
		Entries: []StateRootEntry{
			{Domain: CheckpointAccord, ObjectID: AnchorObjectID(CheckpointAccord, idx.AccordID), Head: idx.Head},
		},
	}, signers, ts)
}

// CommitGoalPlan anchors a Nexum GoalPlan (Spec.ID(), Head) with a quorum-certified EpochCommit.
func (l *ReplicatedAuthorityLog) CommitGoalPlan(plan GoalPlan, signers map[string]ed25519.PrivateKey, ts time.Time) (CertifiedCheckpoint, error) {
	return l.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointGoal,
		Entries: []StateRootEntry{
			{Domain: CheckpointGoal, ObjectID: plan.Spec.ID(), Head: plan.Head},
		},
	}, signers, ts)
}

// CommitProtocolV3StoreHead reads the durable ProtocolV3DerivedIndex for protocolID
// from ps and commits its current head into the quorum-certified ReplicatedAuthorityLog.
func (l *ReplicatedAuthorityLog) CommitProtocolV3StoreHead(ps *ProtocolV3Store, protocolID string, signers map[string]ed25519.PrivateKey, ts time.Time) (CertifiedCheckpoint, error) {
	if ps == nil {
		return CertifiedCheckpoint{}, ErrInvalidCheckpointPayload
	}
	idx, err := ps.View(protocolID)
	if err != nil {
		return CertifiedCheckpoint{}, err
	}
	return l.CommitProtocolV3Index(idx, signers, ts)
}

// CommitAccordV3StoreHead reads the durable AccordV3DerivedIndex for accordID
// from as and commits its current head into the quorum-certified ReplicatedAuthorityLog.
func (l *ReplicatedAuthorityLog) CommitAccordV3StoreHead(as *AccordV3Store, accordID string, signers map[string]ed25519.PrivateKey, ts time.Time) (CertifiedCheckpoint, error) {
	if as == nil {
		return CertifiedCheckpoint{}, ErrInvalidCheckpointPayload
	}
	idx, err := as.View(accordID)
	if err != nil {
		return CertifiedCheckpoint{}, err
	}
	return l.CommitAccordV3Index(idx, signers, ts)
}

// CommitGoalStoreHead reads the durable GoalPlan for goalID from gs and
// commits its current head into the quorum-certified ReplicatedAuthorityLog.
func (l *ReplicatedAuthorityLog) CommitGoalStoreHead(gs *GoalStore, goalID string, signers map[string]ed25519.PrivateKey, ts time.Time) (CertifiedCheckpoint, error) {
	if gs == nil {
		return CertifiedCheckpoint{}, ErrInvalidCheckpointPayload
	}
	plan, err := gs.View(goalID)
	if err != nil {
		return CertifiedCheckpoint{}, err
	}
	return l.CommitGoalPlan(plan, signers, ts)
}

func authorityLogWALPath(store *Store, storeID string) string {
	if store == nil || store.dir == "" {
		return ""
	}
	return filepath.Join(store.dir, storeID+authorityLogWALExt)
}

func appendAuthorityLogWALFrameAAD(dst []byte, store *Store, storeID string, seq uint64) []byte {
	base := store.backend.aad(storeID)
	dst = append(dst, base...)
	dst = append(dst, ":wal:"...)
	return binary.BigEndian.AppendUint64(dst, seq)
}

func readAuthorityWALFrames(store *Store, storeID, walPath string, startSeq uint64) ([]CertifiedCheckpoint, bool, error) {
	info, err := os.Lstat(walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false, ErrCorruptStore
	}
	f, err := os.Open(walPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	nonceSize := store.aead.NonceSize()
	minPayload := nonceSize + store.aead.Overhead()
	var hdr [8]byte
	var aadBuf []byte
	seq := startSeq
	var out []CertifiedCheckpoint

	for {
		n, err := io.ReadFull(f, hdr[:])
		if err == io.EOF && n == 0 {
			break
		}
		if err != nil {
			return nil, true, ErrCorruptStore
		}
		if string(hdr[:4]) != authorityLogWALMagic {
			return nil, true, ErrCorruptStore
		}
		frameLen := binary.BigEndian.Uint32(hdr[4:8])
		if ok, err := nexw5.TryCheckAuthorityWalFrameLen(int64(frameLen), int64(minPayload), int64(maxCheckpoint)); err != nil || !ok {
			return nil, true, ErrCorruptStore
		}
		frame := make([]byte, int(frameLen))
		if _, err := io.ReadFull(f, frame); err != nil {
			return nil, true, ErrCorruptStore
		}
		store.checkpointReads.Add(1)
		store.authDecryptOps.Add(1)
		aadBuf = appendAuthorityLogWALFrameAAD(aadBuf[:0], store, storeID, seq)
		plain, err := store.aead.Open(nil, frame[:nonceSize], frame[nonceSize:], aadBuf)
		if err != nil {
			return nil, true, ErrCorruptStore
		}
		var cp CertifiedCheckpoint
		if json.Unmarshal(plain, &cp) != nil {
			return nil, true, ErrCorruptStore
		}
		out = append(out, cp)
		seq++
	}
	return out, true, nil
}

func (l *ReplicatedAuthorityLog) persistAppendLocked(cp CertifiedCheckpoint) error {
	if l.store == nil {
		return nil
	}
	walPath := authorityLogWALPath(l.store, l.storeID)
	if walPath == "" || !l.basePersisted {
		nextEntries := make([]CertifiedCheckpoint, len(l.entries)+1)
		for i, existing := range l.entries {
			nextEntries[i] = existing.Clone()
		}
		nextEntries[len(l.entries)] = cp.Clone()
		rec := storedAuthorityLog{
			Version:          authorityLogStoreVersion,
			ClusterID:        l.cluster.ClusterID(),
			Mode:             l.cluster.Mode(),
			AuthoritySetHash: l.authoritySetHash,
			Checkpoints:      nextEntries,
		}
		err := l.store.withLocked(l.storeID, func(tx checkpointTx) error {
			return l.store.writeWith(tx, l.storeID, rec)
		})
		if err == nil && walPath != "" {
			l.basePersisted = true
			l.baseCount = len(nextEntries)
		}
		return err
	}

	plain, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	nonceSize := l.store.aead.NonceSize()
	payloadLen := nonceSize + len(plain) + l.store.aead.Overhead()
	if payloadLen > maxCheckpoint {
		return errors.New("nex: checkpoint size limit exceeded")
	}
	seq := uint64(len(l.entries))
	frame := make([]byte, 8+nonceSize, 8+payloadLen)
	copy(frame[:4], authorityLogWALMagic)
	binary.BigEndian.PutUint32(frame[4:8], uint32(payloadLen))
	if _, err := rand.Read(frame[8 : 8+nonceSize]); err != nil {
		return err
	}
	l.walAADBuf = appendAuthorityLogWALFrameAAD(l.walAADBuf[:0], l.store, l.storeID, seq)
	frame = l.store.aead.Seal(frame, frame[8:8+nonceSize], plain, l.walAADBuf)

	return l.store.withLocked(l.storeID, func(tx checkpointTx) error {
		created := false
		if !l.walCreated {
			if _, statErr := os.Lstat(walPath); errors.Is(statErr, os.ErrNotExist) {
				created = true
			}
		}
		f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			return err
		}
		var prevSize int64
		if info, statErr := f.Stat(); statErr == nil {
			prevSize = info.Size()
		}
		if _, err := f.Write(frame); err != nil {
			_ = f.Truncate(prevSize)
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		l.store.checkpointWrites.Add(1)
		if created {
			if err := l.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
		}
		l.walCreated = true
		return nil
	})
}

const authorityHexDigits = "0123456789abcdef"

func validStateRootHex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func encodeDigestHex(sum [sha256.Size]byte) string {
	var buf [sha256.Size * 2]byte
	for i, b := range sum {
		buf[i*2] = authorityHexDigits[b>>4]
		buf[i*2+1] = authorityHexDigits[b&0x0f]
	}
	return string(buf[:])
}

func appendAuthorityJSONString(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			raw, _ := json.Marshal(s)
			return append(dst, raw...)
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	return append(dst, '"')
}

func appendStateRootEntryJSON(dst []byte, e StateRootEntry) []byte {
	dst = append(dst, `{"domain":`...)
	dst = appendAuthorityJSONString(dst, string(e.Domain))
	dst = append(dst, `,"object_id":`...)
	dst = appendAuthorityJSONString(dst, e.ObjectID)
	dst = append(dst, `,"head":`...)
	dst = appendAuthorityJSONString(dst, e.Head)
	return append(dst, '}')
}

func appendCheckpointPayloadJSON(dst []byte, payload CheckpointPayload) []byte {
	dst = append(dst, `{"domain":`...)
	dst = appendAuthorityJSONString(dst, string(payload.Domain))
	dst = append(dst, `,"entries":[`...)
	for i, e := range payload.Entries {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = appendStateRootEntryJSON(dst, e)
	}
	dst = append(dst, ']')
	if payload.SummaryHash != "" {
		dst = append(dst, `,"summary_hash":`...)
		dst = appendAuthorityJSONString(dst, payload.SummaryHash)
	}
	return append(dst, '}')
}

func hashSortedStateRootEntries(bufPtr *[]byte, entries []StateRootEntry) string {
	if len(entries) == 0 {
		return emptyStateRoot
	}
	var stack [512]byte
	need := len(authorityLogStateDomain) + 4 + len(entries)*192
	var buf []byte
	heapBacked := false
	if bufPtr != nil && cap(*bufPtr) >= need {
		buf = (*bufPtr)[:0]
		heapBacked = true
	} else if need <= len(stack) {
		buf = stack[:0]
	} else {
		buf = make([]byte, 0, need)
		heapBacked = true
	}
	buf = append(buf, authorityLogStateDomain...)
	buf = append(buf, '[')
	for i, e := range entries {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendStateRootEntryJSON(buf, e)
	}
	buf = append(buf, ']')
	sum := sha256.Sum256(buf)
	if bufPtr != nil && heapBacked {
		*bufPtr = buf[:0]
	}
	return encodeDigestHex(sum)
}

func safeCheckpointDomain(d CheckpointDomain) string {
	if s := string(d); len(s) <= 32 && utf8.ValidString(s) {
		return s
	}
	return "__invalid__"
}

func toNexw5StateRootEntries(entries []StateRootEntry) []nexw5.StateRootEntrySpec {
	specs := make([]nexw5.StateRootEntrySpec, len(entries))
	for i, e := range entries {
		objOK, headOK := validStateRootHex(e.ObjectID), validStateRootHex(e.Head)
		specs[i] = nexw5.StateRootEntrySpec{
			Domain: safeCheckpointDomain(e.Domain), ObjectId: boundedUTF8Sample(e.ObjectID, 64, objOK),
			Head: boundedUTF8Sample(e.Head, 64, headOK), ObjectIdHexOk: objOK, HeadHexOk: headOK,
		}
	}
	return specs
}

func canonicalizeCheckpointPayload(payload CheckpointPayload) (CheckpointPayload, error) {
	var specs []nexw5.StateRootEntrySpec
	if len(payload.Entries) > 0 && len(payload.Entries) <= maxCheckpointEntriesPerLog {
		specs = toNexw5StateRootEntries(payload.Entries)
	}
	res, err := nexw5.TryCanonicalizeCheckpointPayload(safeCheckpointDomain(payload.Domain), payload.SummaryHash == "", validStateRootHex(payload.SummaryHash), int64(len(payload.Entries)), specs)
	if err != nil {
		return CheckpointPayload{}, fmt.Errorf("%w: checkpoint payload validation failed", ErrInvalidCheckpointPayload)
	}
	if !res.Ok {
		switch res.Code {
		case 1:
			return CheckpointPayload{}, fmt.Errorf("%w: unsupported domain %q", ErrInvalidCheckpointPayload, string(payload.Domain))
		case 2:
			return CheckpointPayload{}, fmt.Errorf("%w: entries count %d out of bounds [1,%d]", ErrInvalidCheckpointPayload, len(payload.Entries), maxCheckpointEntriesPerLog)
		case 3:
			return CheckpointPayload{}, fmt.Errorf("%w: invalid summary_hash", ErrInvalidCheckpointPayload)
		case 4:
			return CheckpointPayload{}, fmt.Errorf("%w: invalid entry domain %q", ErrInvalidCheckpointPayload, string(payload.Entries[res.FailIndex].Domain))
		case 5:
			return CheckpointPayload{}, fmt.Errorf("%w: entry domain %q does not match payload domain %q", ErrInvalidCheckpointPayload, string(payload.Entries[res.FailIndex].Domain), string(payload.Domain))
		case 6:
			return CheckpointPayload{}, fmt.Errorf("%w: entry object_id and head must be lowercase SHA-256 hex digests", ErrInvalidCheckpointPayload)
		case 7:
			dup := res.SortedEntries[res.FailIndex]
			return CheckpointPayload{}, fmt.Errorf("%w: duplicate entry (%s, %s)", ErrInvalidCheckpointPayload, dup.Domain, dup.ObjectId)
		default:
			return CheckpointPayload{}, ErrInvalidCheckpointPayload
		}
	}
	return CheckpointPayload{Domain: payload.Domain, Entries: fromNexw5StateRootEntries(res.SortedEntries), SummaryHash: payload.SummaryHash}, nil
}

func compareStateRootEntries(a, b StateRootEntry) int {
	if c := cmp.Compare(string(a.Domain), string(b.Domain)); c != 0 {
		return c
	}
	return cmp.Compare(a.ObjectID, b.ObjectID)
}

func stateRootEntriesStrictlySorted(entries []StateRootEntry) bool {
	if len(entries) <= 1 {
		return true
	}
	for start := 0; start < len(entries)-1; start += maxCheckpointEntriesPerLog - 1 {
		end := min(start+maxCheckpointEntriesPerLog, len(entries))
		ok, err := nexw5.TryStateRootEntriesStrictlySorted(toNexw5StateRootEntries(entries[start:end]))
		if err != nil || !ok {
			return false
		}
		if end == len(entries) {
			break
		}
	}
	return true
}

func mergeSortedStateRoots(dst, base, updates []StateRootEntry) []StateRootEntry {
	need := len(base) + len(updates)
	if cap(dst) < need {
		newCap := cap(dst) * 2
		if newCap < need {
			newCap = need
		}
		dst = make([]StateRootEntry, 0, newCap)
	} else {
		dst = dst[:0]
	}
	i, j := 0, 0
	for i < len(base) && j < len(updates) {
		c := compareStateRootEntries(base[i], updates[j])
		switch {
		case c < 0:
			dst = append(dst, base[i])
			i++
		case c > 0:
			dst = append(dst, updates[j])
			j++
		default:
			dst = append(dst, updates[j])
			i++
			j++
		}
	}
	dst = append(dst, base[i:]...)
	dst = append(dst, updates[j:]...)
	return dst
}

func deriveAuthorityLogStoreID(clusterID, authoritySetHash string) string {
	var stack [256]byte
	need := len(authorityLogStoreIDDomain) + len(clusterID) + 1 + len(authoritySetHash)
	var buf []byte
	if need <= len(stack) {
		buf = stack[:0]
	} else {
		buf = make([]byte, 0, need)
	}
	buf = append(buf, authorityLogStoreIDDomain...)
	buf = append(buf, clusterID...)
	buf = append(buf, 0)
	buf = append(buf, authoritySetHash...)
	return encodeDigestHex(sha256.Sum256(buf))
}
