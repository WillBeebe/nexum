package consensus

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"time"
)

// ClusterConfig configures a deterministic multi-authority consensus Cluster or AuthoritySigner.
type ClusterConfig struct {
	ClusterID   string       `json:"cluster_id"`
	Mode        QuorumMode   `json:"mode"`
	Authorities AuthoritySet `json:"authorities"`
	InitialView uint64       `json:"initial_view,omitempty"`
}

type signerSlotKey struct {
	view   uint64
	height uint64
}

// AuthoritySigner enforces per-authority Raft/HotStuff cross-view safety invariants:
//   - Monotonic view tracking: once the authority signs a ViewChangeVote for newView,
//     it refuses to sign Prepare or Commit votes for any view < newView.
//   - No same-(phase, view, height) double-voting.
//   - HotStuff SafeNode lock rule: prior to signing a PhaseCommit vote for (v, h, A),
//     the authority locks on PrepareQC(v, h, A). Once locked, it refuses to sign any
//     conflicting PhasePrepare or PhaseCommit vote at height h unless presented with
//     a verified PrepareQC at strictly higher view (> lockedQC.View).
//   - ViewChangeVote generation embeds the authority's LockedQC (signed in-transcript)
//     so view-change quorums always propagate locks across views.
type AuthoritySigner struct {
	mu             sync.Mutex
	clusterID      string
	mode           QuorumMode
	authorities    AuthoritySet
	authorityID    string
	privKey        ed25519.PrivateKey
	highestView    uint64
	committedH     uint64
	headCommitHash string
	lockedQC       *QuorumCertificate
	preparedVotes  map[signerSlotKey]Vote
	commitVotes    map[signerSlotKey]Vote
}

// NewAuthoritySigner initializes a sovereign per-authority voting state machine for authorityID.
func NewAuthoritySigner(cfg ClusterConfig, authorityID string, priv ed25519.PrivateKey) (*AuthoritySigner, error) {
	if err := validateClusterID(cfg.ClusterID); err != nil {
		return nil, err
	}
	if err := cfg.Mode.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.Authorities.Validate(); err != nil {
		return nil, err
	}
	member, ok := cfg.Authorities.Lookup(authorityID)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAuthority, authorityID)
	}
	if err := validateEd25519PrivKey(priv); err != nil {
		return nil, err
	}
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), member.PubKey) {
		return nil, fmt.Errorf("%w: private key does not match authority %q", ErrInvalidSignature, authorityID)
	}
	return &AuthoritySigner{
		clusterID:      cfg.ClusterID,
		mode:           cfg.Mode,
		authorities:    cfg.Authorities.Clone(),
		authorityID:    authorityID,
		privKey:        slices.Clone(priv),
		highestView:    cfg.InitialView,
		committedH:     0,
		headCommitHash: GenesisPrevCommitHash,
		preparedVotes:  make(map[signerSlotKey]Vote),
		commitVotes:    make(map[signerSlotKey]Vote),
	}, nil
}

// AuthorityID returns this signer's canonical authority ID.
func (s *AuthoritySigner) AuthorityID() string {
	return s.authorityID
}

// HighestView returns the highest monotonic view observed or voted by this authority.
func (s *AuthoritySigner) HighestView() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.highestView
}

// CommittedHeight returns the highest committed height observed by this authority.
func (s *AuthoritySigner) CommittedHeight() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.committedH
}

// LockedQC returns the authority's active HotStuff PrepareQC lock for CommittedHeight()+1, if any.
func (s *AuthoritySigner) LockedQC() (QuorumCertificate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockedQC == nil {
		return QuorumCertificate{}, false
	}
	return s.lockedQC.Clone(), true
}

// SignProposal validates p against this authority's SafeNode lock and signs it if this authority
// is the canonical leader for p.View.
func (s *AuthoritySigner) SignProposal(p Proposal) (Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if p.ClusterID != s.clusterID {
		return Proposal{}, fmt.Errorf("%w: foreign cluster %q", ErrInvalidProposal, p.ClusterID)
	}
	if p.QuorumMode != s.mode {
		return Proposal{}, fmt.Errorf("%w: quorum mode mismatch", ErrInvalidQuorumMode)
	}
	if p.ProposerID != s.authorityID {
		return Proposal{}, fmt.Errorf("%w: proposer %q != signer %q", ErrNotLeader, p.ProposerID, s.authorityID)
	}
	leaderID, err := s.authorities.leaderIDForView(p.View)
	if err != nil {
		return Proposal{}, err
	}
	if leaderID != s.authorityID {
		return Proposal{}, fmt.Errorf("%w: signer %q is not leader for view %d", ErrNotLeader, s.authorityID, p.View)
	}
	if p.View < s.highestView {
		return Proposal{}, fmt.Errorf("%w: proposal view %d < signer highest view %d", ErrStaleView, p.View, s.highestView)
	}
	if p.Height != s.committedH+1 {
		return Proposal{}, fmt.Errorf("%w: proposal height %d != expected %d", ErrStaleHeight, p.Height, s.committedH+1)
	}
	if p.PrevCommitHash != s.headCommitHash {
		return Proposal{}, fmt.Errorf("%w: proposal prev hash mismatch", ErrPrevCommitMismatch)
	}
	if p.JustifyQC != nil {
		if err := verifyProposalJustifyQC(s.authorities, p, *p.JustifyQC); err != nil {
			return Proposal{}, err
		}
	}
	if err := s.checkSafeNodeLocked(p); err != nil {
		return Proposal{}, err
	}
	if p.View > s.highestView {
		s.highestView = p.View
	}
	return SignProposal(s.privKey, p)
}

// VotePrepare verifies proposal p (including leader signature and JustifyQC), enforces
// monotonic view tracking, no same-slot double-voting, and the HotStuff SafeNode lock rule,
// and returns a signed PhasePrepare Vote.
func (s *AuthoritySigner) VotePrepare(p Proposal) (Vote, error) {
	if err := VerifyProposal(s.authorities, p); err != nil {
		return Vote{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if p.ClusterID != s.clusterID {
		return Vote{}, fmt.Errorf("%w: foreign cluster %q", ErrInvalidProposal, p.ClusterID)
	}
	if p.QuorumMode != s.mode {
		return Vote{}, fmt.Errorf("%w: quorum mode mismatch", ErrInvalidQuorumMode)
	}
	if p.Height != s.committedH+1 {
		return Vote{}, fmt.Errorf("%w: proposal height %d != expected %d", ErrStaleHeight, p.Height, s.committedH+1)
	}
	if p.PrevCommitHash != s.headCommitHash {
		return Vote{}, fmt.Errorf("%w: proposal prev hash mismatch", ErrPrevCommitMismatch)
	}
	if p.View < s.highestView {
		return Vote{}, fmt.Errorf("%w: proposal view %d < signer highest view %d", ErrStaleView, p.View, s.highestView)
	}

	slot := signerSlotKey{view: p.View, height: p.Height}
	if prev, exists := s.preparedVotes[slot]; exists {
		prevTarget, err := prev.targetDigestBytes()
		if err != nil {
			return Vote{}, err
		}
		pTarget, err := p.targetDigestBytes()
		if err != nil {
			return Vote{}, err
		}
		if prevTarget == pTarget {
			return prev.Clone(), nil
		}
		return Vote{}, fmt.Errorf("%w: refusing to double-vote PhasePrepare at (view=%d, height=%d)", ErrEquivocation, p.View, p.Height)
	}

	if err := s.checkSafeNodeLocked(p); err != nil {
		return Vote{}, err
	}
	if p.JustifyQC != nil && (s.lockedQC == nil || p.JustifyQC.View > s.lockedQC.View) {
		qcCopy := p.JustifyQC.Clone()
		s.lockedQC = &qcCopy
	}
	if p.View > s.highestView {
		s.highestView = p.View
	}

	vote, err := NewVoteFromProposal(s.authorityID, s.privKey, p)
	if err != nil {
		return Vote{}, err
	}
	s.preparedVotes[slot] = vote.Clone()
	return vote, nil
}

// VoteCommit verifies prepareQC (PhasePrepare), enforces monotonic view & SafeNode lock safety,
// atomically updates the authority's LockedQC to prepareQC BEFORE signing, and returns a signed
// PhaseCommit Vote bound to prepareQC.
func (s *AuthoritySigner) VoteCommit(prepareQC QuorumCertificate) (Vote, error) {
	if prepareQC.Phase != PhasePrepare {
		return Vote{}, fmt.Errorf("%w: VoteCommit requires %q QC", ErrInvalidQuorumCert, PhasePrepare)
	}
	if err := VerifyQuorumCertificate(s.authorities, prepareQC); err != nil {
		return Vote{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if prepareQC.ClusterID != s.clusterID {
		return Vote{}, fmt.Errorf("%w: foreign cluster %q", ErrInvalidQuorumCert, prepareQC.ClusterID)
	}
	if prepareQC.QuorumMode != s.mode {
		return Vote{}, fmt.Errorf("%w: quorum mode mismatch", ErrInvalidQuorumMode)
	}
	if prepareQC.Height != s.committedH+1 {
		return Vote{}, fmt.Errorf("%w: prepareQC height %d != expected %d", ErrStaleHeight, prepareQC.Height, s.committedH+1)
	}
	if prepareQC.PrevCommitHash != s.headCommitHash {
		return Vote{}, fmt.Errorf("%w: prepareQC prev hash mismatch", ErrPrevCommitMismatch)
	}
	if prepareQC.View < s.highestView {
		return Vote{}, fmt.Errorf("%w: prepareQC view %d < signer highest view %d", ErrStaleView, prepareQC.View, s.highestView)
	}
	if s.lockedQC != nil && s.lockedQC.Height == prepareQC.Height {
		lockedVal, err := s.lockedQC.valueDigestBytes()
		if err != nil {
			return Vote{}, err
		}
		qcVal, err := prepareQC.valueDigestBytes()
		if err != nil {
			return Vote{}, err
		}
		if qcVal != lockedVal && prepareQC.View <= s.lockedQC.View {
			return Vote{}, fmt.Errorf("%w: prepareQC at view %d conflicts with lock at view %d", ErrSafetyLockViolation, prepareQC.View, s.lockedQC.View)
		}
	}

	slot := signerSlotKey{view: prepareQC.View, height: prepareQC.Height}
	if prev, exists := s.commitVotes[slot]; exists {
		qcHash, err := prepareQC.hashBytes()
		if err != nil {
			return Vote{}, err
		}
		if digestHexEqual(qcHash, prev.JustifyQCHash) {
			return prev.Clone(), nil
		}
		return Vote{}, fmt.Errorf("%w: refusing to double-vote PhaseCommit at (view=%d, height=%d)", ErrEquivocation, prepareQC.View, prepareQC.Height)
	}

	// Lock atomically BEFORE emitting PhaseCommit signature.
	if s.lockedQC == nil || prepareQC.View >= s.lockedQC.View {
		qcCopy := prepareQC.Clone()
		s.lockedQC = &qcCopy
	}
	if prepareQC.View > s.highestView {
		s.highestView = prepareQC.View
	}

	vote, err := NewCommitVoteFromPrepareQC(s.authorityID, s.privKey, prepareQC)
	if err != nil {
		return Vote{}, err
	}
	s.commitVotes[slot] = vote.Clone()
	return vote, nil
}

// SignViewChange advances the signer's monotonic highestView to newView (so it will never
// retroactively vote in any view < newView) and emits a signed ViewChangeVote embedding
// the authority's highest LockedQC (if locked for CommittedHeight()+1).
func (s *AuthoritySigner) SignViewChange(newView uint64) (ViewChangeVote, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if newView == 0 || newView <= s.highestView {
		return ViewChangeVote{}, fmt.Errorf("%w: newView %d must exceed signer highestView %d", ErrStaleView, newView, s.highestView)
	}
	var locked *QuorumCertificate
	if s.lockedQC != nil && s.lockedQC.Height == s.committedH+1 {
		qcCopy := s.lockedQC.Clone()
		locked = &qcCopy
	}
	vc, err := SignViewChangeVote(s.privKey, ViewChangeVote{
		ClusterID:       s.clusterID,
		QuorumMode:      s.mode,
		NewView:         newView,
		CommittedHeight: s.committedH,
		HeadCommitHash:  s.headCommitHash,
		LockedQC:        locked,
		VoterID:         s.authorityID,
	})
	if err != nil {
		return ViewChangeVote{}, err
	}
	s.highestView = newView
	return vc, nil
}

// ObserveCommit verifies commit and advances the signer's committed head, releasing
// the height lock for the completed epoch.
func (s *AuthoritySigner) ObserveCommit(commit EpochCommit) error {
	if commit.ClusterID != s.clusterID {
		return fmt.Errorf("%w: foreign cluster %q", ErrInvalidEpochCommit, commit.ClusterID)
	}
	if commit.QuorumMode != s.mode {
		return fmt.Errorf("%w: quorum mode mismatch", ErrInvalidQuorumMode)
	}
	if err := VerifyEpochCommit(s.authorities, commit); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if commit.Height != s.committedH+1 {
		return fmt.Errorf("%w: commit height %d != expected %d", ErrStaleHeight, commit.Height, s.committedH+1)
	}
	if commit.PrevCommitHash != s.headCommitHash {
		return fmt.Errorf("%w: prev commit hash mismatch", ErrPrevCommitMismatch)
	}
	if s.lockedQC != nil && s.lockedQC.Height == commit.Height {
		lockedVal, err := s.lockedQC.valueDigestBytes()
		if err != nil {
			return err
		}
		commitVal, err := commit.valueDigestBytes()
		if err != nil {
			return err
		}
		if commitVal != lockedVal && commit.PrepareQC.View <= s.lockedQC.View {
			return fmt.Errorf("%w: commit conflicts with signer locked PrepareQC at view %d", ErrSafetyLockViolation, s.lockedQC.View)
		}
	}
	s.committedH = commit.Height
	s.headCommitHash = commit.CommitHash
	s.lockedQC = nil
	if commit.View > s.highestView {
		s.highestView = commit.View
	}
	for k := range s.preparedVotes {
		if k.height <= s.committedH {
			delete(s.preparedVotes, k)
		}
	}
	for k := range s.commitVotes {
		if k.height <= s.committedH {
			delete(s.commitVotes, k)
		}
	}
	return nil
}

func (s *AuthoritySigner) checkSafeNodeLocked(p Proposal) error {
	if s.lockedQC == nil || s.lockedQC.Height != p.Height {
		return nil
	}
	lockedVal, err := s.lockedQC.valueDigestBytes()
	if err != nil {
		return err
	}
	pVal, err := p.valueDigestBytes()
	if err != nil {
		return err
	}
	if pVal == lockedVal {
		return nil
	}
	if p.JustifyQC != nil && p.JustifyQC.View > s.lockedQC.View {
		return nil
	}
	return fmt.Errorf("%w: proposal conflicts with locked PrepareQC at view %d (no justify_qc with view > %d)",
		ErrSafetyLockViolation, s.lockedQC.View, s.lockedQC.View)
}

type pendingRound struct {
	proposal      Proposal
	valueDigest   [sha256.Size]byte
	prepareTarget [sha256.Size]byte
	prepareVotes  map[string]Vote
	prepareQC     *QuorumCertificate
	commitVotes   map[string]Vote
}

// Cluster implements a deterministic, concurrency-safe two-phase multi-authority consensus
// engine supporting both Raft crash-fault majority (QuorumMajority) and HotStuff-style
// Byzantine quorums (QuorumBFT), HotStuff SafeNode lock enforcement across view changes,
// PrepareQC propagation via ViewChangeVotes, hash-chained EpochCommits, and real-time
// same-view & cross-view equivocation detection.
type Cluster struct {
	mu          sync.RWMutex
	clusterID   string
	mode        QuorumMode
	authorities AuthoritySet
	quorumSize  int
	maxFaults   int

	view         uint64
	height       uint64
	headHash     string
	commits      []EpochCommit
	pending      *pendingRound
	lockedQC     *QuorumCertificate // active HotStuff PrepareQC lock for uncommitted height (height+1)
	lastCommitQC *QuorumCertificate // CommitQC of the latest finalized EpochCommit at height
	detector     *EquivocationDetector
}

// NewCluster validates cfg and initializes a Cluster at height 0 with GenesisPrevCommitHash.
func NewCluster(cfg ClusterConfig) (*Cluster, error) {
	if err := validateClusterID(cfg.ClusterID); err != nil {
		return nil, err
	}
	if err := cfg.Mode.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.Authorities.Validate(); err != nil {
		return nil, err
	}
	quorum, err := cfg.Authorities.QuorumSize(cfg.Mode)
	if err != nil {
		return nil, err
	}
	maxFaults, err := cfg.Authorities.MaxFaults(cfg.Mode)
	if err != nil {
		return nil, err
	}
	detector, err := NewEquivocationDetector(cfg.Authorities)
	if err != nil {
		return nil, err
	}
	return &Cluster{
		clusterID:   cfg.ClusterID,
		mode:        cfg.Mode,
		authorities: cfg.Authorities.Clone(),
		quorumSize:  quorum,
		maxFaults:   maxFaults,
		view:        cfg.InitialView,
		height:      0,
		headHash:    GenesisPrevCommitHash,
		detector:    detector,
	}, nil
}

// ClusterID returns the immutable cluster identifier.
func (c *Cluster) ClusterID() string {
	return c.clusterID
}

// Mode returns the configured QuorumMode (QuorumMajority or QuorumBFT).
func (c *Cluster) Mode() QuorumMode {
	return c.mode
}

// Authorities returns a deep copy of the cluster's canonical AuthoritySet.
func (c *Cluster) Authorities() AuthoritySet {
	return c.authorities.Clone()
}

// QuorumSize returns the required unique signer threshold for PrepareQC, CommitQC, and view changes.
func (c *Cluster) QuorumSize() int {
	return c.quorumSize
}

// MaxFaults returns the maximum tolerable faults f under the configured QuorumMode.
func (c *Cluster) MaxFaults() int {
	return c.maxFaults
}

// View returns the current monotonic view/term number.
func (c *Cluster) View() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.view
}

// Height returns the highest committed epoch height (0 before the first commit).
func (c *Cluster) Height() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.height
}

// HeadHash returns the latest committed CommitHash (or GenesisPrevCommitHash at height 0).
func (c *Cluster) HeadHash() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.headHash
}

// Leader returns the deterministic leader AuthorityMember for the current view.
func (c *Cluster) Leader() AuthorityMember {
	c.mu.RLock()
	view := c.view
	c.mu.RUnlock()
	leader, _ := c.authorities.LeaderForView(view)
	return leader
}

// LockedQC returns the active HotStuff PrepareQC lock for Height()+1, if locked.
func (c *Cluster) LockedQC() (QuorumCertificate, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lockedQC == nil {
		return QuorumCertificate{}, false
	}
	return c.lockedQC.Clone(), true
}

// CommittedQC returns the PhaseCommit QuorumCertificate of the latest committed epoch, if any.
func (c *Cluster) CommittedQC() (QuorumCertificate, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastCommitQC == nil {
		return QuorumCertificate{}, false
	}
	return c.lastCommitQC.Clone(), true
}

// PendingProposal returns the active uncommitted proposal for the current round, if any.
func (c *Cluster) PendingProposal() (Proposal, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return Proposal{}, false
	}
	return c.pending.proposal.Clone(), true
}

// PendingPrepareQC returns the PrepareQC formed for the current active round, if Phase 1 completed.
func (c *Cluster) PendingPrepareQC() (QuorumCertificate, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil || c.pending.prepareQC == nil {
		return QuorumCertificate{}, false
	}
	return c.pending.prepareQC.Clone(), true
}

// PendingPrepareVoteCount returns the number of distinct valid PhasePrepare votes in the current round.
func (c *Cluster) PendingPrepareVoteCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return 0
	}
	return len(c.pending.prepareVotes)
}

// PendingCommitVoteCount returns the number of distinct valid PhaseCommit votes in the current round.
func (c *Cluster) PendingCommitVoteCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return 0
	}
	return len(c.pending.commitVotes)
}

// PendingVoteCount returns total distinct PhasePrepare + PhaseCommit votes collected in the current round.
func (c *Cluster) PendingVoteCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return 0
	}
	return len(c.pending.prepareVotes) + len(c.pending.commitVotes)
}

// Commits returns a deep-cloned slice of all committed EpochCommits in height order.
func (c *Cluster) Commits() []EpochCommit {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.commits) == 0 {
		return nil
	}
	out := make([]EpochCommit, len(c.commits))
	for i, commit := range c.commits {
		out[i] = commit.Clone()
	}
	return out
}

// LatestCommit returns the latest committed EpochCommit, if any.
func (c *Cluster) LatestCommit() (EpochCommit, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.commits) == 0 {
		return EpochCommit{}, false
	}
	return c.commits[len(c.commits)-1].Clone(), true
}

// CommitAt returns the committed EpochCommit at 1-indexed height, if present.
func (c *Cluster) CommitAt(height uint64) (EpochCommit, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if height == 0 || height > uint64(len(c.commits)) {
		return EpochCommit{}, false
	}
	return c.commits[height-1].Clone(), true
}

// Equivocations returns deep-cloned EquivocationEvidence proofs detected by this cluster.
func (c *Cluster) Equivocations() []EquivocationEvidence {
	return c.detector.Evidence()
}

// VerifyLog runs pure offline VerifyEpochChain over the cluster's committed log.
// An empty cluster (height 0) is trivially valid and returns nil.
func (c *Cluster) VerifyLog() error {
	commits := c.Commits()
	if len(commits) == 0 {
		return nil
	}
	return VerifyEpochChain(c.authorities, commits)
}

// NextProposal constructs an unsigned Proposal template bound to the cluster's current view,
// next height (Height()+1), HeadHash(), and view leader. If the cluster holds a LockedQC for
// Height()+1, NextProposal enforces HotStuff safety (rejecting conflicting values with
// ErrSafetyLockViolation) and automatically attaches JustifyQC = LockedQC.
func (c *Cluster) NextProposal(stateRoot, payloadHash string, ts time.Time) (Proposal, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.nextProposalLocked(stateRoot, payloadHash, ts)
}

// NextLockedProposal constructs an unsigned re-proposal template directly from the cluster's
// active LockedQC for Height()+1 (attaching JustifyQC = LockedQC). Returns ErrMissingPrepareQC
// if no active lock exists.
func (c *Cluster) NextLockedProposal() (Proposal, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lockedQC == nil || c.lockedQC.Height != c.height+1 {
		return Proposal{}, ErrMissingPrepareQC
	}
	if c.lockedQC.View >= c.view {
		return Proposal{}, fmt.Errorf("%w: advance view past lockedQC view %d before re-proposing", ErrStaleView, c.lockedQC.View)
	}
	leaderID, err := c.authorities.leaderIDForView(c.view)
	if err != nil {
		return Proposal{}, err
	}
	qcCopy := c.lockedQC.Clone()
	return Proposal{
		ClusterID:      c.clusterID,
		QuorumMode:     c.mode,
		View:           c.view,
		Height:         c.height + 1,
		PrevCommitHash: c.headHash,
		StateRoot:      qcCopy.StateRoot,
		PayloadHash:    qcCopy.PayloadHash,
		TimestampUTC:   qcCopy.TimestampUTC.UTC().Truncate(0),
		JustifyQC:      &qcCopy,
		ProposerID:     leaderID,
	}, nil
}

func (c *Cluster) nextProposalLocked(stateRoot, payloadHash string, ts time.Time) (Proposal, error) {
	if !validHexHash(stateRoot) {
		return Proposal{}, fmt.Errorf("%w: state_root: %w", ErrInvalidProposal, ErrInvalidHash)
	}
	if !validHexHash(payloadHash) {
		return Proposal{}, fmt.Errorf("%w: payload_hash: %w", ErrInvalidProposal, ErrInvalidHash)
	}
	utcTS := ts.UTC().Truncate(0)
	if err := validateTimestampUTC(utcTS); err != nil {
		return Proposal{}, fmt.Errorf("%w: %w", ErrInvalidProposal, err)
	}
	leaderID, err := c.authorities.leaderIDForView(c.view)
	if err != nil {
		return Proposal{}, err
	}
	var justify *QuorumCertificate
	if c.lockedQC != nil && c.lockedQC.Height == c.height+1 {
		if c.lockedQC.StateRoot != stateRoot || c.lockedQC.PayloadHash != payloadHash || !c.lockedQC.TimestampUTC.Equal(utcTS) {
			return Proposal{}, fmt.Errorf("%w: locked on PrepareQC from view %d", ErrSafetyLockViolation, c.lockedQC.View)
		}
		if c.lockedQC.View >= c.view {
			return Proposal{}, fmt.Errorf("%w: advance view past lockedQC view %d before re-proposing", ErrStaleView, c.lockedQC.View)
		}
		qcCopy := c.lockedQC.Clone()
		justify = &qcCopy
	}
	return Proposal{
		ClusterID:      c.clusterID,
		QuorumMode:     c.mode,
		View:           c.view,
		Height:         c.height + 1,
		PrevCommitHash: c.headHash,
		StateRoot:      stateRoot,
		PayloadHash:    payloadHash,
		TimestampUTC:   utcTS,
		JustifyQC:      justify,
		ProposerID:     leaderID,
	}, nil
}

// SubmitProposal validates and activates a leader-signed Proposal for the current (View, Height+1).
// Enforces signature verification, equivocation detection, leader identity, monotonic (View, Height),
// PrevCommitHash linkage, AND the HotStuff SafeNode lock rule against LockedQC.
func (c *Cluster) SubmitProposal(p Proposal) error {
	if p.ClusterID != c.clusterID {
		return fmt.Errorf("%w: foreign cluster %q (expected %q)", ErrInvalidProposal, p.ClusterID, c.clusterID)
	}
	if p.QuorumMode != c.mode {
		return fmt.Errorf("%w: quorum mode %q does not match cluster mode %q", ErrInvalidQuorumMode, p.QuorumMode, c.mode)
	}
	if err := VerifyProposalSignature(c.authorities, p); err != nil {
		return err
	}
	target, err := p.targetDigestBytes()
	if err != nil {
		return err
	}
	valDigest, err := p.valueDigestBytes()
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if ev, obsErr := c.detector.ObserveProposal(p); obsErr != nil {
		return obsErr
	} else if ev != nil {
		return &EquivocationError{Evidence: *ev}
	}

	if p.View != c.view {
		return fmt.Errorf("%w: proposal view %d != cluster view %d", ErrStaleView, p.View, c.view)
	}
	leaderID, err := c.authorities.leaderIDForView(c.view)
	if err != nil {
		return err
	}
	if p.ProposerID != leaderID {
		return fmt.Errorf("%w: got %q, expected %q for view %d", ErrNotLeader, p.ProposerID, leaderID, c.view)
	}
	if p.Height != c.height+1 {
		return fmt.Errorf("%w: proposal height %d != expected %d", ErrStaleHeight, p.Height, c.height+1)
	}
	if p.PrevCommitHash != c.headHash {
		return fmt.Errorf("%w: got %s, expected %s", ErrPrevCommitMismatch, p.PrevCommitHash, c.headHash)
	}

	if p.JustifyQC != nil {
		if ev, obsErr := c.observeQCVotesLocked(*p.JustifyQC); obsErr != nil {
			return obsErr
		} else if ev != nil {
			return &EquivocationError{Evidence: *ev}
		}
	}

	// HotStuff SafeNode lock rule: if locked on a PrepareQC for this height, the proposal MUST
	// either carry the identical value OR present a verified JustifyQC from a strictly higher view.
	if c.lockedQC != nil && c.lockedQC.Height == p.Height {
		lockedVal, err := c.lockedQC.valueDigestBytes()
		if err != nil {
			return err
		}
		sameValue := valDigest == lockedVal
		higherJustify := p.JustifyQC != nil && p.JustifyQC.View > c.lockedQC.View
		if !sameValue && !higherJustify {
			return fmt.Errorf("%w: proposal conflicts with locked PrepareQC at view %d", ErrSafetyLockViolation, c.lockedQC.View)
		}
		if higherJustify {
			qcCopy := p.JustifyQC.Clone()
			c.lockedQC = &qcCopy
		}
	} else if p.JustifyQC != nil {
		qcCopy := p.JustifyQC.Clone()
		c.lockedQC = &qcCopy
	}

	if c.pending != nil {
		if c.pending.prepareTarget == target {
			return nil
		}
		return ErrProposalConflict
	}
	c.pending = &pendingRound{
		proposal:      p.Clone(),
		valueDigest:   valDigest,
		prepareTarget: target,
		prepareVotes:  make(map[string]Vote, c.quorumSize),
		commitVotes:   make(map[string]Vote, c.quorumSize),
	}
	return nil
}

// SubmitPrepareQC verifies and installs an externally formed PhasePrepare QuorumCertificate
// for Height()+1, advancing the cluster's HotStuff LockedQC (and activating Phase 2 if it
// matches the current pending round).
func (c *Cluster) SubmitPrepareQC(qc QuorumCertificate) error {
	if qc.ClusterID != c.clusterID {
		return fmt.Errorf("%w: foreign cluster %q", ErrInvalidQuorumCert, qc.ClusterID)
	}
	if qc.QuorumMode != c.mode {
		return fmt.Errorf("%w: quorum mode mismatch", ErrInvalidQuorumMode)
	}
	if qc.Phase != PhasePrepare {
		return fmt.Errorf("%w: expected %q QC", ErrInvalidQuorumCert, PhasePrepare)
	}
	if err := VerifyQuorumCertificate(c.authorities, qc); err != nil {
		return err
	}
	qcVal, err := qc.valueDigestBytes()
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if ev, obsErr := c.observeQCVotesLocked(qc); obsErr != nil {
		return obsErr
	} else if ev != nil {
		return &EquivocationError{Evidence: *ev}
	}
	if qc.Height != c.height+1 {
		return fmt.Errorf("%w: prepareQC height %d != expected %d", ErrStaleHeight, qc.Height, c.height+1)
	}
	if qc.PrevCommitHash != c.headHash {
		return fmt.Errorf("%w: prepareQC prev hash mismatch", ErrPrevCommitMismatch)
	}
	if c.lockedQC != nil && c.lockedQC.Height == qc.Height {
		lockedVal, err := c.lockedQC.valueDigestBytes()
		if err != nil {
			return err
		}
		if qcVal != lockedVal && qc.View <= c.lockedQC.View {
			return fmt.Errorf("%w: prepareQC conflicts with locked PrepareQC at view %d", ErrSafetyLockViolation, c.lockedQC.View)
		}
	}
	if c.lockedQC == nil || qc.View >= c.lockedQC.View {
		qcCopy := qc.Clone()
		c.lockedQC = &qcCopy
	}
	if c.pending != nil && c.pending.proposal.View == qc.View && c.pending.valueDigest == qcVal && c.pending.prepareQC == nil {
		qcCopy := qc.Clone()
		c.pending.prepareQC = &qcCopy
	}
	return nil
}

// SubmitVote verifies an authority's signed PhasePrepare or PhaseCommit Vote, runs
// same-view and cross-view equivocation detection BEFORE round-mismatch checks,
// advances Phase 1 -> LockedQC (PrepareQC) on quorum prepare votes, and atomically
// forms and appends a hash-chained EpochCommit on quorum commit votes.
//   - Returns (nil, nil) while collecting PhasePrepare votes (including when PrepareQC locks)
//     or PhaseCommit votes before commit quorum.
//   - Returns (&commit, nil) when the Qth PhaseCommit vote finalizes the EpochCommit.
func (c *Cluster) SubmitVote(v Vote) (*EpochCommit, error) {
	if v.ClusterID != c.clusterID {
		return nil, fmt.Errorf("%w: foreign cluster %q (expected %q)", ErrInvalidVote, v.ClusterID, c.clusterID)
	}
	if v.QuorumMode != c.mode {
		return nil, fmt.Errorf("%w: quorum mode %q does not match cluster mode %q", ErrInvalidQuorumMode, v.QuorumMode, c.mode)
	}
	if err := VerifyVote(c.authorities, v); err != nil {
		return nil, err
	}
	target, err := v.targetDigestBytes()
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Always run same-view & cross-view equivocation detection first.
	if ev, obsErr := c.detector.ObserveVote(v); obsErr != nil {
		return nil, obsErr
	} else if ev != nil {
		if c.pending != nil && v.View == c.view && v.Height == c.height+1 {
			delete(c.pending.prepareVotes, v.VoterID)
			delete(c.pending.commitVotes, v.VoterID)
		}
		return nil, &EquivocationError{Evidence: *ev}
	}

	if v.View != c.view {
		return nil, fmt.Errorf("%w: vote view %d != cluster view %d", ErrStaleView, v.View, c.view)
	}
	if v.Height != c.height+1 {
		return nil, fmt.Errorf("%w: vote height %d != expected %d", ErrStaleHeight, v.Height, c.height+1)
	}
	if c.pending == nil {
		return nil, ErrNoActiveProposal
	}

	switch v.Phase {
	case PhasePrepare:
		if target != c.pending.prepareTarget {
			return nil, fmt.Errorf("%w: prepare vote does not match active proposal", ErrProposalMismatch)
		}
		if _, dup := c.pending.prepareVotes[v.VoterID]; dup {
			return nil, fmt.Errorf("%w: %q already voted prepare in view %d height %d", ErrDuplicateSigner, v.VoterID, v.View, v.Height)
		}
		if c.pending.prepareQC != nil {
			// PrepareQC already locked; accept late distinct prepare vote idempotently without mutating PrepareQC.
			c.pending.prepareVotes[v.VoterID] = v.Clone()
			return nil, nil
		}
		c.pending.prepareVotes[v.VoterID] = v.Clone()
		if len(c.pending.prepareVotes) < c.quorumSize {
			return nil, nil
		}
		votes := make([]Vote, 0, len(c.pending.prepareVotes))
		for _, vote := range c.pending.prepareVotes {
			votes = append(votes, vote)
		}
		prepQC, err := BuildQuorumCertificate(c.authorities, votes)
		if err != nil {
			return nil, err
		}
		qcCopy := prepQC.Clone()
		c.pending.prepareQC = &qcCopy
		lockedCopy := prepQC.Clone()
		c.lockedQC = &lockedCopy
		return nil, nil

	case PhaseCommit:
		if c.pending.prepareQC == nil {
			return nil, ErrMissingPrepareQC
		}
		prepHash, err := c.pending.prepareQC.hashBytes()
		if err != nil {
			return nil, err
		}
		vVal, err := v.valueDigestBytes()
		if err != nil {
			return nil, err
		}
		if vVal != c.pending.valueDigest || v.JustifyView != c.pending.prepareQC.View || !digestHexEqual(prepHash, v.JustifyQCHash) {
			return nil, fmt.Errorf("%w: commit vote does not match locked PrepareQC", ErrProposalMismatch)
		}
		if _, dup := c.pending.commitVotes[v.VoterID]; dup {
			return nil, fmt.Errorf("%w: %q already voted commit in view %d height %d", ErrDuplicateSigner, v.VoterID, v.View, v.Height)
		}
		c.pending.commitVotes[v.VoterID] = v.Clone()
		if len(c.pending.commitVotes) < c.quorumSize {
			return nil, nil
		}
		votes := make([]Vote, 0, len(c.pending.commitVotes))
		for _, vote := range c.pending.commitVotes {
			votes = append(votes, vote)
		}
		commitQC, err := BuildQuorumCertificate(c.authorities, votes)
		if err != nil {
			return nil, err
		}
		commit, err := NewEpochCommit(*c.pending.prepareQC, commitQC)
		if err != nil {
			return nil, err
		}
		if err := VerifyEpochCommit(c.authorities, commit); err != nil {
			return nil, err
		}
		c.appendVerifiedCommitLocked(commit)
		cloned := commit.Clone()
		return &cloned, nil

	default:
		return nil, ErrInvalidPhase
	}
}

// AdvanceView performs a deterministic Raft/HotStuff leader failover to newView.
// Views are strictly monotonic (newView > current view). Any uncommitted pending round
// is cleared while Committed log AND active HotStuff LockedQC are strictly preserved.
func (c *Cluster) AdvanceView(newView uint64) (AuthorityMember, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if newView <= c.view {
		return AuthorityMember{}, fmt.Errorf("%w: new view %d must exceed current view %d", ErrStaleView, newView, c.view)
	}
	c.view = newView
	c.pending = nil
	return c.authorities.LeaderForView(newView)
}

// AdvanceViewWithQuorum advances the cluster to newView only if a valid quorum of distinct
// authorities signed ViewChangeVotes anchored to the cluster's committed head. It verifies
// every voter's attached LockedQC, extracts the highest-view PrepareQC (highQC) across the
// entire quorum, and locks the cluster on highQC so the next view MUST respect HotStuff safety.
func (c *Cluster) AdvanceViewWithQuorum(newView uint64, votes []ViewChangeVote) (AuthorityMember, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if newView <= c.view {
		return AuthorityMember{}, fmt.Errorf("%w: new view %d must exceed current view %d", ErrStaleView, newView, c.view)
	}
	seen := make(map[string]struct{}, len(votes))
	var highQC *QuorumCertificate
	if c.lockedQC != nil && c.lockedQC.Height == c.height+1 {
		qcCopy := c.lockedQC.Clone()
		highQC = &qcCopy
	}

	for _, v := range votes {
		if v.ClusterID != c.clusterID {
			return AuthorityMember{}, fmt.Errorf("%w: foreign cluster %q", ErrInvalidViewChange, v.ClusterID)
		}
		if v.QuorumMode != c.mode {
			return AuthorityMember{}, fmt.Errorf("%w: quorum mode mismatch", ErrInvalidQuorumMode)
		}
		if v.NewView != newView {
			return AuthorityMember{}, fmt.Errorf("%w: vote new_view %d != %d", ErrInvalidViewChange, v.NewView, newView)
		}
		if v.CommittedHeight != c.height || v.HeadCommitHash != c.headHash {
			return AuthorityMember{}, fmt.Errorf("%w: view-change vote head mismatch", ErrPrevCommitMismatch)
		}
		if err := VerifyViewChangeVote(c.authorities, v); err != nil {
			return AuthorityMember{}, err
		}
		if _, dup := seen[v.VoterID]; dup {
			return AuthorityMember{}, fmt.Errorf("%w: %q", ErrDuplicateSigner, v.VoterID)
		}
		seen[v.VoterID] = struct{}{}

		if v.LockedQC != nil {
			if ev, obsErr := c.observeQCVotesLocked(*v.LockedQC); obsErr != nil {
				return AuthorityMember{}, obsErr
			} else if ev != nil {
				return AuthorityMember{}, &EquivocationError{Evidence: *ev}
			}
			if highQC == nil || v.LockedQC.View > highQC.View {
				qcCopy := v.LockedQC.Clone()
				highQC = &qcCopy
			} else if v.LockedQC.View == highQC.View {
				vVal, err := v.LockedQC.valueDigestBytes()
				if err != nil {
					return AuthorityMember{}, err
				}
				hVal, err := highQC.valueDigestBytes()
				if err != nil {
					return AuthorityMember{}, err
				}
				if vVal != hVal {
					return AuthorityMember{}, fmt.Errorf("%w: conflicting locked QCs at view %d", ErrEquivocation, highQC.View)
				}
			}
		}
	}
	if len(seen) < c.quorumSize {
		return AuthorityMember{}, fmt.Errorf("%w: view-change got %d, need %d (%s)", ErrInsufficientQuorum, len(seen), c.quorumSize, c.mode)
	}
	c.view = newView
	c.lockedQC = highQC
	c.pending = nil
	return c.authorities.LeaderForView(newView)
}

// ApplyEpochCommit verifies and appends an externally formed two-phase EpochCommit
// (e.g., during replica synchronization or recovery). Both PrepareQC and CommitQC votes
// are fed into the EquivocationDetector so any Byzantine same-view or cross-view lock
// violation is recorded even across replicas.
func (c *Cluster) ApplyEpochCommit(commit EpochCommit) error {
	if commit.ClusterID != c.clusterID {
		return fmt.Errorf("%w: foreign cluster %q (expected %q)", ErrInvalidEpochCommit, commit.ClusterID, c.clusterID)
	}
	if commit.QuorumMode != c.mode {
		return fmt.Errorf("%w: quorum mode %q does not match cluster mode %q", ErrInvalidQuorumMode, commit.QuorumMode, c.mode)
	}
	if err := VerifyEpochCommit(c.authorities, commit); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applyVerifiedEpochCommitLocked(commit)
}

func (c *Cluster) applyVerifiedEpochCommitLocked(commit EpochCommit) error {
	// Always record PrepareQC and CommitQC votes in the equivocation detector even if
	// commit.Height <= c.height (catches Byzantine conflicting commits at already-committed heights).
	firstEv, _ := c.detector.observeVerifiedEpochCommit(commit)

	if commit.Height != c.height+1 {
		if firstEv != nil {
			return &EquivocationError{Evidence: *firstEv}
		}
		return fmt.Errorf("%w: commit height %d != expected %d", ErrStaleHeight, commit.Height, c.height+1)
	}
	if len(c.commits) > 0 && commit.View < c.commits[len(c.commits)-1].View {
		return fmt.Errorf("%w: commit view %d < last committed view %d", ErrStaleView, commit.View, c.commits[len(c.commits)-1].View)
	}
	if commit.PrevCommitHash != c.headHash {
		return fmt.Errorf("%w: got %s, expected %s", ErrPrevCommitMismatch, commit.PrevCommitHash, c.headHash)
	}
	if c.lockedQC != nil && c.lockedQC.Height == commit.Height {
		lockedVal, err := c.lockedQC.valueDigestBytes()
		if err != nil {
			return err
		}
		commitVal, err := commit.valueDigestBytes()
		if err != nil {
			return err
		}
		if commitVal != lockedVal && commit.PrepareQC.View <= c.lockedQC.View {
			if firstEv != nil {
				return &EquivocationError{Evidence: *firstEv}
			}
			return fmt.Errorf("%w: commit conflicts with locked PrepareQC at view %d", ErrSafetyLockViolation, c.lockedQC.View)
		}
	}
	if commit.View > c.view {
		c.view = commit.View
	}
	c.appendVerifiedCommitLocked(commit)
	return nil
}

// PrepareCommitWithSigners executes the full two-phase (Proposal -> PrepareQC -> CommitQC)
// certification using signers WITHOUT mutating cluster state. Callers can durably persist
// the returned EpochCommit before applying it via ApplyEpochCommit.
func (c *Cluster) PrepareCommitWithSigners(signers map[string]ed25519.PrivateKey, stateRoot, payloadHash string, ts time.Time) (EpochCommit, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	commit, _, err := c.prepareCommitWithSignersLocked(signers, stateRoot, payloadHash, ts)
	return commit, err
}

// CommitWithSigners atomically executes full two-phase consensus (Proposal -> PrepareQC ->
// CommitQC -> EpochCommit) using signers, verifies every signature and safety lock, records
// proposal and votes in the EquivocationDetector, and appends the commit.
// Safe for concurrent calls from multiple goroutines.
func (c *Cluster) CommitWithSigners(signers map[string]ed25519.PrivateKey, stateRoot, payloadHash string, ts time.Time) (EpochCommit, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	commit, proposal, err := c.prepareCommitWithSignersLocked(signers, stateRoot, payloadHash, ts)
	if err != nil {
		return EpochCommit{}, err
	}
	if ev, obsErr := c.detector.ObserveProposal(proposal); obsErr != nil {
		return EpochCommit{}, obsErr
	} else if ev != nil {
		return EpochCommit{}, &EquivocationError{Evidence: *ev}
	}
	if err := c.applyVerifiedEpochCommitLocked(commit); err != nil {
		return EpochCommit{}, err
	}
	return commit.Clone(), nil
}

func (c *Cluster) prepareCommitWithSignersLocked(signers map[string]ed25519.PrivateKey, stateRoot, payloadHash string, ts time.Time) (EpochCommit, Proposal, error) {
	if c.pending != nil {
		return EpochCommit{}, Proposal{}, ErrProposalConflict
	}
	tmpl, err := c.nextProposalLocked(stateRoot, payloadHash, ts)
	if err != nil {
		return EpochCommit{}, Proposal{}, err
	}
	leaderPriv, ok := signers[tmpl.ProposerID]
	if !ok {
		return EpochCommit{}, Proposal{}, fmt.Errorf("%w: leader %q signer key not provided", ErrNotLeader, tmpl.ProposerID)
	}
	proposal, err := SignProposal(leaderPriv, tmpl)
	if err != nil {
		return EpochCommit{}, Proposal{}, err
	}
	if err := VerifyProposal(c.authorities, proposal); err != nil {
		return EpochCommit{}, Proposal{}, err
	}

	signerIDs := make([]string, 0, len(signers))
	for id := range signers {
		signerIDs = append(signerIDs, id)
	}
	slices.SortFunc(signerIDs, cmp.Compare)

	prepVotes := make([]Vote, 0, len(signerIDs))
	for _, id := range signerIDs {
		member, exists := c.authorities.memberByID(id)
		if !exists {
			return EpochCommit{}, Proposal{}, fmt.Errorf("%w: %q", ErrUnknownAuthority, id)
		}
		priv := signers[id]
		if err := validateEd25519PrivKey(priv); err != nil {
			return EpochCommit{}, Proposal{}, err
		}
		if !bytes.Equal(priv.Public().(ed25519.PublicKey), member.PubKey) {
			return EpochCommit{}, Proposal{}, fmt.Errorf("%w: signer key for %q does not match authority set", ErrInvalidSignature, id)
		}
		v, err := NewVoteFromProposal(id, priv, proposal)
		if err != nil {
			return EpochCommit{}, Proposal{}, err
		}
		prepVotes = append(prepVotes, v)
	}
	if len(prepVotes) < c.quorumSize {
		return EpochCommit{}, Proposal{}, fmt.Errorf("%w: got %d, need %d (%s)", ErrInsufficientQuorum, len(prepVotes), c.quorumSize, c.mode)
	}
	prepQC, err := BuildQuorumCertificate(c.authorities, prepVotes)
	if err != nil {
		return EpochCommit{}, Proposal{}, err
	}

	commitVotes := make([]Vote, 0, len(signerIDs))
	for _, id := range signerIDs {
		v, err := NewCommitVoteFromPrepareQC(id, signers[id], prepQC)
		if err != nil {
			return EpochCommit{}, Proposal{}, err
		}
		commitVotes = append(commitVotes, v)
	}
	commitQC, err := BuildQuorumCertificate(c.authorities, commitVotes)
	if err != nil {
		return EpochCommit{}, Proposal{}, err
	}
	commit, err := NewEpochCommit(prepQC, commitQC)
	if err != nil {
		return EpochCommit{}, Proposal{}, err
	}
	if err := VerifyEpochCommit(c.authorities, commit); err != nil {
		return EpochCommit{}, Proposal{}, err
	}
	return commit, proposal, nil
}

func (c *Cluster) observeQCVotesLocked(qc QuorumCertificate) (*EquivocationEvidence, error) {
	return c.detector.ObserveQC(qc)
}

func (c *Cluster) appendVerifiedCommitLocked(commit EpochCommit) {
	cloned := commit.Clone()
	c.commits = append(c.commits, cloned)
	c.height = cloned.Height
	c.headHash = cloned.CommitHash
	qc := cloned.QC()
	c.lastCommitQC = &qc
	c.lockedQC = nil
	c.pending = nil
}
