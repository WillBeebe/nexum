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

	"github.com/WillBeebe/nexum/v3/internal/consensus/internal/consensuscore"
)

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

type AuthoritySigner struct {
	mu            sync.Mutex
	clusterID     string
	mode          QuorumMode
	authorityID   string
	authorities   AuthoritySet
	privKey       ed25519.PrivateKey
	state         consensuscore.SignerState
	lockedQC      *QuorumCertificate
	preparedVotes map[signerSlotKey]Vote
	commitVotes   map[signerSlotKey]Vote
}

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
	authSet := cfg.Authorities.Clone()
	st, err := consensuscore.TrySignerInit(cfg.ClusterID, string(cfg.Mode), authorityID, authSet.authorityIDs(), cfg.InitialView)
	if err != nil {
		return nil, err
	}
	return &AuthoritySigner{
		clusterID:     cfg.ClusterID,
		mode:          cfg.Mode,
		authorityID:   authorityID,
		authorities:   authSet,
		privKey:       slices.Clone(priv),
		state:         st,
		preparedVotes: make(map[signerSlotKey]Vote),
		commitVotes:   make(map[signerSlotKey]Vote),
	}, nil
}

func (s *AuthoritySigner) AuthorityID() string { return s.authorityID }

func (s *AuthoritySigner) HighestView() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.HighestView
}

func (s *AuthoritySigner) CommittedHeight() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.CommittedH
}

func (s *AuthoritySigner) LockedQC() (QuorumCertificate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockedQC == nil {
		return QuorumCertificate{}, false
	}
	return s.lockedQC.Clone(), true
}

func (s *AuthoritySigner) SignProposal(p Proposal) (Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if p.JustifyQC != nil {
		if err := verifyProposalJustifyQC(s.authorities, p, *p.JustifyQC); err != nil {
			return Proposal{}, err
		}
	}
	pVal, err := p.ValueDigest()
	if err != nil {
		return Proposal{}, err
	}
	var jView uint64
	if p.JustifyQC != nil {
		jView = p.JustifyQC.View
	}
	res, fErr := consensuscore.TrySignerStepSignProposal(
		s.state, p.ClusterID, string(p.QuorumMode), p.ProposerID,
		p.View, p.Height, p.PrevCommitHash, pVal, p.JustifyQC != nil, jView,
	)
	if fErr != nil {
		return Proposal{}, fErr
	}
	if !res.Ok {
		return Proposal{}, mapConsensusErr(res.Err)
	}
	s.state = res.Val
	return SignProposal(s.privKey, p)
}

func (s *AuthoritySigner) VotePrepare(p Proposal) (Vote, error) {
	if err := VerifyProposal(s.authorities, p); err != nil {
		return Vote{}, err
	}
	pTarget, err := p.TargetDigest()
	if err != nil {
		return Vote{}, err
	}
	pVal, err := p.ValueDigest()
	if err != nil {
		return Vote{}, err
	}
	var jSum consensuscore.QCSummary
	if p.JustifyQC != nil {
		jSum, err = p.JustifyQC.toSummary()
		if err != nil {
			return Vote{}, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	slot := signerSlotKey{view: p.View, height: p.Height}
	var priorTarget string
	prevVote, hasPrior := s.preparedVotes[slot]
	if hasPrior {
		priorTarget, err = prevVote.TargetDigest()
		if err != nil {
			return Vote{}, err
		}
	}
	res, fErr := consensuscore.TrySignerStepVotePrepare(
		s.state, p.ClusterID, string(p.QuorumMode), p.View, p.Height,
		p.PrevCommitHash, pTarget, pVal, p.JustifyQC != nil, jSum, hasPrior, priorTarget,
	)
	if fErr != nil {
		return Vote{}, fErr
	}
	if !res.Ok {
		return Vote{}, mapConsensusErr(res.Err)
	}
	if res.Val.ReplaySlot {
		return prevVote.Clone(), nil
	}
	vote, err := NewVoteFromProposal(s.authorityID, s.privKey, p)
	if err != nil {
		return Vote{}, err
	}
	s.state = res.Val.State
	if p.JustifyQC != nil && (s.lockedQC == nil || p.JustifyQC.View > s.lockedQC.View) {
		qcCopy := p.JustifyQC.Clone()
		s.lockedQC = &qcCopy
	}
	s.preparedVotes[slot] = vote.Clone()
	return vote, nil
}

func (s *AuthoritySigner) VoteCommit(prepareQC QuorumCertificate) (Vote, error) {
	if prepareQC.Phase != PhasePrepare {
		return Vote{}, fmt.Errorf("%w: VoteCommit requires %q QC", ErrInvalidQuorumCert, PhasePrepare)
	}
	if err := VerifyQuorumCertificate(s.authorities, prepareQC); err != nil {
		return Vote{}, err
	}
	qSum, err := prepareQC.toSummary()
	if err != nil {
		return Vote{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	slot := signerSlotKey{view: prepareQC.View, height: prepareQC.Height}
	var priorQCHash string
	prevVote, hasPrior := s.commitVotes[slot]
	if hasPrior {
		priorQCHash = prevVote.JustifyQCHash
	}
	res, fErr := consensuscore.TrySignerStepVoteCommit(s.state, qSum, hasPrior, priorQCHash)
	if fErr != nil {
		return Vote{}, fErr
	}
	if !res.Ok {
		return Vote{}, mapConsensusErr(res.Err)
	}
	if res.Val.ReplaySlot {
		return prevVote.Clone(), nil
	}
	vote, err := NewCommitVoteFromPrepareQC(s.authorityID, s.privKey, prepareQC)
	if err != nil {
		return Vote{}, err
	}
	s.state = res.Val.State
	if s.lockedQC == nil || prepareQC.View >= s.lockedQC.View {
		qcCopy := prepareQC.Clone()
		s.lockedQC = &qcCopy
	}
	s.commitVotes[slot] = vote.Clone()
	return vote, nil
}

func (s *AuthoritySigner) SignViewChange(newView uint64) (ViewChangeVote, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, fErr := consensuscore.TrySignerStepViewChange(s.state, newView)
	if fErr != nil {
		return ViewChangeVote{}, fErr
	}
	if !res.Ok {
		return ViewChangeVote{}, mapConsensusErr(res.Err)
	}
	var locked *QuorumCertificate
	if res.Val.F1 && s.lockedQC != nil {
		qcCopy := s.lockedQC.Clone()
		locked = &qcCopy
	}
	vc, err := SignViewChangeVote(s.privKey, ViewChangeVote{
		ClusterID:       s.state.ClusterId,
		QuorumMode:      QuorumMode(s.state.QuorumMode),
		NewView:         newView,
		CommittedHeight: s.state.CommittedH,
		HeadCommitHash:  s.state.HeadCommitHash,
		LockedQC:        locked,
		VoterID:         s.state.AuthorityId,
	})
	if err != nil {
		return ViewChangeVote{}, err
	}
	s.state = res.Val.F0
	return vc, nil
}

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
	cVal, err := commit.ValueDigest()
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	res, fErr := consensuscore.TrySignerStepObserveCommit(
		s.state, commit.ClusterID, string(commit.QuorumMode),
		commit.Height, commit.View, commit.PrevCommitHash, commit.CommitHash, cVal, commit.PrepareQC.View,
	)
	if fErr != nil {
		return fErr
	}
	if !res.Ok {
		return mapConsensusErr(res.Err)
	}
	s.state = res.Val
	s.lockedQC = nil
	for k := range s.preparedVotes {
		if k.height <= s.state.CommittedH {
			delete(s.preparedVotes, k)
		}
	}
	for k := range s.commitVotes {
		if k.height <= s.state.CommittedH {
			delete(s.commitVotes, k)
		}
	}
	return nil
}

type pendingRound struct {
	proposal      Proposal
	valueDigest   [sha256.Size]byte
	prepareTarget [sha256.Size]byte
	prepareVotes  map[string]Vote
	prepareQC     *QuorumCertificate
	commitVotes   map[string]Vote
}

type Cluster struct {
	mu           sync.RWMutex
	clusterID    string
	mode         QuorumMode
	quorumSize   int
	maxFaults    int
	authorities  AuthoritySet
	state        consensuscore.ClusterState
	commits      []EpochCommit
	pending      *pendingRound
	lockedQC     *QuorumCertificate
	lastCommitQC *QuorumCertificate
	detector     *EquivocationDetector
}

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
	authSet := cfg.Authorities.Clone()
	st, err := consensuscore.TryClusterInit(cfg.ClusterID, string(cfg.Mode), authSet.authorityIDs(), int64(quorum), int64(maxFaults), cfg.InitialView)
	if err != nil {
		return nil, err
	}
	return &Cluster{
		clusterID:   cfg.ClusterID,
		mode:        cfg.Mode,
		quorumSize:  quorum,
		maxFaults:   maxFaults,
		authorities: authSet,
		state:       st,
		detector:    detector,
	}, nil
}

func (c *Cluster) ClusterID() string         { return c.clusterID }
func (c *Cluster) Mode() QuorumMode          { return c.mode }
func (c *Cluster) Authorities() AuthoritySet { return c.authorities.Clone() }
func (c *Cluster) QuorumSize() int           { return c.quorumSize }
func (c *Cluster) MaxFaults() int            { return c.maxFaults }

func (c *Cluster) View() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.View
}

func (c *Cluster) Height() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.Height
}

func (c *Cluster) HeadHash() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.HeadHash
}

func (c *Cluster) Leader() AuthorityMember {
	c.mu.RLock()
	view := c.state.View
	c.mu.RUnlock()
	leader, _ := c.authorities.LeaderForView(view)
	return leader
}

func (c *Cluster) LockedQC() (QuorumCertificate, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lockedQC == nil {
		return QuorumCertificate{}, false
	}
	return c.lockedQC.Clone(), true
}

func (c *Cluster) CommittedQC() (QuorumCertificate, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastCommitQC == nil {
		return QuorumCertificate{}, false
	}
	return c.lastCommitQC.Clone(), true
}

func (c *Cluster) PendingProposal() (Proposal, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return Proposal{}, false
	}
	return c.pending.proposal.Clone(), true
}

func (c *Cluster) PendingPrepareQC() (QuorumCertificate, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil || c.pending.prepareQC == nil {
		return QuorumCertificate{}, false
	}
	return c.pending.prepareQC.Clone(), true
}

func (c *Cluster) PendingPrepareVoteCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return 0
	}
	return len(c.pending.prepareVotes)
}

func (c *Cluster) PendingCommitVoteCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return 0
	}
	return len(c.pending.commitVotes)
}

func (c *Cluster) PendingVoteCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.pending == nil {
		return 0
	}
	return len(c.pending.prepareVotes) + len(c.pending.commitVotes)
}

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

func (c *Cluster) LatestCommit() (EpochCommit, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.commits) == 0 {
		return EpochCommit{}, false
	}
	return c.commits[len(c.commits)-1].Clone(), true
}

func (c *Cluster) CommitAt(height uint64) (EpochCommit, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if height == 0 || height > uint64(len(c.commits)) {
		return EpochCommit{}, false
	}
	return c.commits[height-1].Clone(), true
}

func (c *Cluster) Equivocations() []EquivocationEvidence { return c.detector.Evidence() }

func (c *Cluster) VerifyLog() error {
	commits := c.Commits()
	if len(commits) == 0 {
		return nil
	}
	return VerifyEpochChain(c.authorities, commits)
}

func (c *Cluster) NextProposal(stateRoot, payloadHash string, ts time.Time) (Proposal, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.nextProposalLocked(stateRoot, payloadHash, ts)
}

func (c *Cluster) NextLockedProposal() (Proposal, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	res, err := consensuscore.TryClusterPlanNextProposal(c.state, "", "", "", false, false, 0, true)
	if err != nil {
		return Proposal{}, err
	}
	if !res.Ok {
		return Proposal{}, mapConsensusErr(res.Err)
	}
	tpl := res.Val
	qcCopy := c.lockedQC.Clone()
	return Proposal{
		ClusterID:      c.state.ClusterId,
		QuorumMode:     QuorumMode(c.state.QuorumMode),
		View:           tpl.View,
		Height:         tpl.Height,
		PrevCommitHash: tpl.PrevCommitHash,
		StateRoot:      tpl.StateRoot,
		PayloadHash:    tpl.PayloadHash,
		TimestampUTC:   qcCopy.TimestampUTC.UTC().Truncate(0),
		JustifyQC:      &qcCopy,
		ProposerID:     tpl.ProposerId,
	}, nil
}

func (c *Cluster) nextProposalLocked(stateRoot, payloadHash string, ts time.Time) (Proposal, error) {
	if len(stateRoot) > 256 || len(payloadHash) > 256 {
		return Proposal{}, fmt.Errorf("%w: %w", ErrInvalidProposal, ErrInvalidHash)
	}
	utcTS := ts.UTC().Truncate(0)
	tsStr, z, off, yr := tsFlags(ts)
	res, err := consensuscore.TryClusterPlanNextProposal(c.state, stateRoot, payloadHash, tsStr, z, off, yr, false)
	if err != nil {
		return Proposal{}, fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if !res.Ok {
		return Proposal{}, mapConsensusErr(res.Err)
	}
	tpl := res.Val
	var justify *QuorumCertificate
	if tpl.AttachLockedQc && c.lockedQC != nil {
		qcCopy := c.lockedQC.Clone()
		justify = &qcCopy
	}
	return Proposal{
		ClusterID:      c.state.ClusterId,
		QuorumMode:     QuorumMode(c.state.QuorumMode),
		View:           tpl.View,
		Height:         tpl.Height,
		PrevCommitHash: tpl.PrevCommitHash,
		StateRoot:      tpl.StateRoot,
		PayloadHash:    tpl.PayloadHash,
		TimestampUTC:   utcTS,
		JustifyQC:      justify,
		ProposerID:     tpl.ProposerId,
	}, nil
}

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
	var jSum consensuscore.QCSummary
	if p.JustifyQC != nil {
		jSum, err = p.JustifyQC.toSummary()
		if err != nil {
			return err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if ev, obsErr := c.detector.ObserveProposal(p); obsErr != nil {
		return obsErr
	} else if ev != nil {
		return &EquivocationError{Evidence: *ev}
	}
	if p.JustifyQC != nil {
		if ev, obsErr := c.observeQCVotesLocked(*p.JustifyQC); obsErr != nil {
			return obsErr
		} else if ev != nil {
			return &EquivocationError{Evidence: *ev}
		}
	}

	res, fErr := consensuscore.TryClusterStepSubmitProposal(
		c.state, p.View, p.ProposerID, p.Height, p.PrevCommitHash,
		encodeDigestHex(target), encodeDigestHex(valDigest), p.JustifyQC != nil, jSum,
	)
	if fErr != nil {
		return fErr
	}
	if !res.Ok {
		return mapConsensusErr(res.Err)
	}
	c.state = res.Val.F0
	if p.JustifyQC != nil && (c.lockedQC == nil || p.JustifyQC.View > c.lockedQC.View) {
		qcCopy := p.JustifyQC.Clone()
		c.lockedQC = &qcCopy
	}
	if !res.Val.F1 {
		c.pending = &pendingRound{
			proposal:      p.Clone(),
			valueDigest:   valDigest,
			prepareTarget: target,
			prepareVotes:  make(map[string]Vote, int(c.state.QuorumSize)),
			commitVotes:   make(map[string]Vote, int(c.state.QuorumSize)),
		}
	}
	return nil
}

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
	qSum, err := qc.toSummary()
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
	res, fErr := consensuscore.TryClusterStepSubmitPrepareQc(c.state, qSum)
	if fErr != nil {
		return fErr
	}
	if !res.Ok {
		return mapConsensusErr(res.Err)
	}
	c.state = res.Val.F0
	if c.lockedQC == nil || qc.View >= c.lockedQC.View {
		qcCopy := qc.Clone()
		c.lockedQC = &qcCopy
	}
	if res.Val.F1 && c.pending != nil {
		qcCopy := qc.Clone()
		c.pending.prepareQC = &qcCopy
	}
	return nil
}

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
	target, err := v.TargetDigest()
	if err != nil {
		return nil, err
	}
	valHex, err := v.ValueDigest()
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if ev, obsErr := c.detector.ObserveVote(v); obsErr != nil {
		return nil, obsErr
	} else if ev != nil {
		if c.pending != nil && v.View == c.state.View && v.Height == c.state.Height+1 {
			delete(c.pending.prepareVotes, v.VoterID)
			delete(c.pending.commitVotes, v.VoterID)
			if scrubbed, scrubErr := consensuscore.TryClusterStepScrubPendingVoter(c.state, v.VoterID); scrubErr == nil {
				c.state = scrubbed
			}
		}
		return nil, &EquivocationError{Evidence: *ev}
	}

	res, fErr := consensuscore.TryClusterStepSubmitVote(
		c.state, string(v.Phase), v.View, v.Height, v.VoterID, target, valHex, v.JustifyView, v.JustifyQCHash,
	)
	if fErr != nil {
		return nil, fErr
	}
	if !res.Ok {
		return nil, mapConsensusErr(res.Err)
	}
	out := res.Val
	if v.Phase == PhasePrepare {
		c.state = out.State
		c.pending.prepareVotes[v.VoterID] = v.Clone()
		if !out.FormPrepareQc {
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
		qSum, err := prepQC.toSummary()
		if err != nil {
			return nil, err
		}
		nextState, err := consensuscore.TryClusterStepInstallFormedPrepareQc(c.state, qSum)
		if err != nil {
			return nil, err
		}
		c.state = nextState
		qcCopy := prepQC.Clone()
		c.pending.prepareQC = &qcCopy
		lockedCopy := prepQC.Clone()
		c.lockedQC = &lockedCopy
		return nil, nil
	}

	c.state = out.State
	c.pending.commitVotes[v.VoterID] = v.Clone()
	if !out.FormCommitQc {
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
}

func (c *Cluster) AdvanceView(newView uint64) (AuthorityMember, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := consensuscore.TryClusterStepAdvanceView(c.state, newView)
	if err != nil {
		return AuthorityMember{}, err
	}
	if !res.Ok {
		return AuthorityMember{}, mapConsensusErr(res.Err)
	}
	c.state = res.Val.F0
	c.pending = nil
	m, _ := c.authorities.memberByID(res.Val.F1)
	return m.Clone(), nil
}

func (c *Cluster) AdvanceViewWithQuorum(newView uint64, votes []ViewChangeVote) (AuthorityMember, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(votes) > 512 {
		return AuthorityMember{}, fmt.Errorf("%w: too many view-change votes", ErrInvalidViewChange)
	}
	items := make([]consensuscore.ViewChangeQuorumItem, len(votes))
	var highQC *QuorumCertificate
	if c.lockedQC != nil && c.lockedQC.Height == c.state.Height+1 {
		qcCopy := c.lockedQC.Clone()
		highQC = &qcCopy
	}
	for i, v := range votes {
		if v.ClusterID == c.state.ClusterId && v.QuorumMode == QuorumMode(c.state.QuorumMode) &&
			v.NewView == newView && v.CommittedHeight == c.state.Height && v.HeadCommitHash == c.state.HeadHash {
			if err := VerifyViewChangeVote(c.authorities, v); err != nil {
				return AuthorityMember{}, err
			}
			if v.LockedQC != nil {
				if ev, obsErr := c.observeQCVotesLocked(*v.LockedQC); obsErr != nil {
					return AuthorityMember{}, obsErr
				} else if ev != nil {
					return AuthorityMember{}, &EquivocationError{Evidence: *ev}
				}
				if highQC == nil || v.LockedQC.View > highQC.View {
					qcCopy := v.LockedQC.Clone()
					highQC = &qcCopy
				}
			}
		}
		item := consensuscore.ViewChangeQuorumItem{
			ClusterId: v.ClusterID, QuorumMode: string(v.QuorumMode), NewView: v.NewView,
			CommittedHeight: v.CommittedHeight, HeadCommitHash: v.HeadCommitHash,
			VoterId: v.VoterID, HasLockedQc: v.LockedQC != nil,
		}
		if v.LockedQC != nil {
			qSum, err := v.LockedQC.toSummary()
			if err != nil {
				return AuthorityMember{}, err
			}
			item.LockedQc = qSum
		}
		items[i] = item
	}
	res, fErr := consensuscore.TryClusterStepAdvanceViewWithQuorum(c.state, newView, items)
	if fErr != nil {
		return AuthorityMember{}, fErr
	}
	if !res.Ok {
		return AuthorityMember{}, mapConsensusErr(res.Err)
	}
	c.state = res.Val.F0
	c.lockedQC = highQC
	c.pending = nil
	m, _ := c.authorities.memberByID(res.Val.F1)
	return m.Clone(), nil
}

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
	firstEv, _ := c.detector.observeVerifiedEpochCommit(commit)
	cVal, err := commit.ValueDigest()
	if err != nil {
		return err
	}
	res, fErr := consensuscore.TryClusterStepApplyCommit(
		c.state, commit.Height, commit.View, commit.PrevCommitHash, commit.CommitHash, cVal, commit.PrepareQC.View,
	)
	if fErr != nil {
		return fErr
	}
	if !res.Ok {
		if firstEv != nil && (res.Err.Sentinel == "ErrStaleHeight" || res.Err.Sentinel == "ErrSafetyLockViolation") {
			return &EquivocationError{Evidence: *firstEv}
		}
		return mapConsensusErr(res.Err)
	}
	c.appendVerifiedCommitLockedWithState(commit, res.Val)
	return nil
}

func (c *Cluster) PrepareCommitWithSigners(signers map[string]ed25519.PrivateKey, stateRoot, payloadHash string, ts time.Time) (EpochCommit, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	commit, _, err := c.prepareCommitWithSignersLocked(signers, stateRoot, payloadHash, ts)
	return commit, err
}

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
	if len(prepVotes) < int(c.state.QuorumSize) {
		return EpochCommit{}, Proposal{}, fmt.Errorf("%w: got %d, need %d (%s)", ErrInsufficientQuorum, len(prepVotes), c.state.QuorumSize, c.state.QuorumMode)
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
	cVal, _ := commit.ValueDigest()
	nextState, err := consensuscore.TryClusterStepApplyCommit(
		c.state, commit.Height, commit.View, commit.PrevCommitHash, commit.CommitHash, cVal, commit.PrepareQC.View,
	)
	if err == nil && nextState.Ok {
		c.appendVerifiedCommitLockedWithState(commit, nextState.Val)
		return
	}
	c.appendVerifiedCommitLockedWithState(commit, c.state)
}

func (c *Cluster) appendVerifiedCommitLockedWithState(commit EpochCommit, nextState consensuscore.ClusterState) {
	cloned := commit.Clone()
	c.commits = append(c.commits, cloned)
	c.state = nextState
	qc := cloned.QC()
	c.lastCommitQC = &qc
	c.lockedQC = nil
	c.pending = nil
}
