package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

const (
	AccordVersion = 1

	AccordSpecHashDomain    = "accord-spec/v1"
	AccordCommandDomain     = "accord-command/v1"
	AccordReceiptHashDomain = "accord-receipt/v1"
	AccordBindingHashDomain = "accord-binding/v1"
	AccordProofHashDomain   = "accord-evidence/v1"
	AccordOutcomeHashDomain = "accord-outcome/v1"

	maxAccordParticipants = 256
	maxAccordRoles        = 512
	maxAccordDomainRoles  = 16
	maxAccordEvidence     = 16
	maxAccordOptions      = 32
	maxAccordPredicates   = 32
	maxAccordVetoEvidence = 16
	maxAccordEvents       = 4096
	minAccordEvents       = 8
	maxAccordSpecBytes    = 1 << 20   // 1 MiB
	maxAccordCommandBytes = 64 << 10  // 64 KiB (non-attest)
	maxAttestCommandBytes = 512 << 10 // 512 KiB (attest)
	maxSealedCommandBytes = 4 << 20   // 4 MiB (8-round sealed vote / 32-option tally)
	maxAccordTotalWeight  = uint64(1) << 50
	maxCachedAccords      = 512
	accordStoreVersion    = 1
)

var (
	ErrAccordSpec         = errors.New("nex: invalid accord specification")
	ErrAccordAuthority    = errors.New("nex: accord permission outside declared role, scope, or expiry")
	ErrAccordPhase        = errors.New("nex: illegal accord transition or height window")
	ErrAccordEvidence     = errors.New("nex: invalid, unpinned, or mismatched accord evidence")
	ErrAccordStale        = errors.New("nex: stale or foreign accord command")
	ErrAccordEquivocation = errors.New("nex: conflicting or duplicate accord ballot")
	ErrAccordBinding      = errors.New("nex: downstream artifact does not match decided accord binding")
)

// AccordPermission scopes what an admitted participant may sign inside an Accord.
type AccordPermission string

const (
	AccordPermitPropose AccordPermission = "propose"
	AccordPermitAttest  AccordPermission = "attest"
	AccordPermitVote    AccordPermission = "vote"
	AccordPermitVeto    AccordPermission = "veto"
	AccordPermitResolve AccordPermission = "resolve"
)

// AccordPhase is the lifecycle state of an Accord.
type AccordPhase string

const (
	AccordPhaseOpen       AccordPhase = "open"
	AccordPhaseDecided    AccordPhase = "decided"
	AccordPhaseDeadlocked AccordPhase = "deadlocked"
	AccordPhaseExpired    AccordPhase = "expired"
)

// AccordRoleGrant grants scoped permissions, optional domain roles, and optional
// voting weight to a single admitted participant.
type AccordRoleGrant struct {
	ID              string             `json:"id"`
	Actor           string             `json:"actor"`
	Scope           string             `json:"scope"`
	DomainRoles     []string           `json:"domain_roles,omitempty"`
	Permissions     []AccordPermission `json:"permissions"`
	Weight          uint64             `json:"weight,omitempty"`
	ExpiresAtHeight uint64             `json:"expires_at_height"`
	LimitsHash      string             `json:"limits_hash"`
}

// BindingKind identifies what concrete downstream artifact an option authorizes.
type BindingKind string

const (
	BindingProtocolSpec BindingKind = "protocol_spec"
	BindingTaskSpec     BindingKind = "task_spec"
	BindingDisposition  BindingKind = "disposition"
)

// OptionBinding commits an option to an enforceable downstream ProtocolSpec,
// TaskSpec, or policy disposition.
type OptionBinding struct {
	Kind           BindingKind   `json:"kind"`
	ProtocolSpec   *ProtocolSpec `json:"protocol_spec,omitempty"`
	TaskSpec       *TaskSpec     `json:"task_spec,omitempty"`
	Disposition    string        `json:"disposition,omitempty"`
	ActionHash     string        `json:"action_hash,omitempty"`
	ParametersHash string        `json:"parameters_hash,omitempty"`
}

// Commitment returns the canonical downstream commitment for a valid binding,
// or "" if the binding is invalid or zero.
func (b OptionBinding) Commitment() string {
	if !validOptionBindingStrings(b) || b.validate() != nil {
		return ""
	}
	switch b.Kind {
	case BindingProtocolSpec:
		return Hash(*b.ProtocolSpec)
	case BindingTaskSpec:
		return b.TaskSpec.ID()
	case BindingDisposition:
		return Hash(struct {
			Domain  string        `json:"domain"`
			Binding OptionBinding `json:"binding"`
		}{AccordBindingHashDomain, b})
	default:
		return ""
	}
}

// AccordOption defines one competing candidate decision with verified evidence
// guards, optional extra mandatory roles, and a concrete downstream binding.
type AccordOption struct {
	ID                  string            `json:"id"`
	Title               string            `json:"title"`
	Priority            uint32            `json:"priority,omitempty"`
	Guard               OptionGuard       `json:"guard,omitempty"`
	ExtraMandatoryRoles []RoleRequirement `json:"extra_mandatory_roles,omitempty"`
	Binding             OptionBinding     `json:"binding"`
}

// AccordSpec fixes the immutable participants, role grants, pinned evidence
// slots, genesis options, height windows, and collective decision rules.
type AccordSpec struct {
	Version          int                `json:"version"`
	Nonce            string             `json:"nonce"`
	Purpose          string             `json:"purpose"`
	Scope            string             `json:"scope"`
	PolicyHash       string             `json:"policy_hash"`
	Participants     []Public           `json:"participants"`
	Roles            []AccordRoleGrant  `json:"roles"`
	Evidence         []EvidenceSlot     `json:"evidence,omitempty"`
	Options          []AccordOption     `json:"options,omitempty"`
	AllowProposals   bool               `json:"allow_proposals,omitempty"`
	ProposalByHeight uint64             `json:"proposal_by_height,omitempty"`
	VoteByHeight     uint64             `json:"vote_by_height"`
	ResolveByHeight  uint64             `json:"resolve_by_height"`
	Rules            DecisionRules      `json:"rules"`
	SealedTally      *SealedTallyConfig `json:"sealed_tally,omitempty"`
	MaxEvents        uint32             `json:"max_events"`
}

// ID returns the domain-separated SHA-256 commitment for this specification.
func (s AccordSpec) ID() string {
	return Hash(struct {
		Domain string     `json:"domain"`
		Spec   AccordSpec `json:"spec"`
	}{AccordSpecHashDomain, s})
}

// ProposePayload adds a candidate option before ProposalByHeight.
type ProposePayload struct {
	Option AccordOption `json:"option"`
}

// AttestPayload supplies a pinned upstream TaskHandoff or ProtocolBundle proof.
type AttestPayload struct {
	EvidenceID string          `json:"evidence_id"`
	Handoff    *TaskHandoff    `json:"handoff,omitempty"`
	Protocol   *ProtocolBundle `json:"protocol,omitempty"`
}

// VotePayload records one participant's signed ballot on a candidate option,
// or a Paillier-sealed full ballot when BallotPrivacySealedPaillier is enabled.
type VotePayload struct {
	OptionID      string               `json:"option_id"`
	Position      BallotPosition       `json:"position"`
	RationaleHash string               `json:"rationale_hash"`
	Sealed        *SealedBallotPayload `json:"sealed,omitempty"`
}

// VetoPayload records one participant's signed bounded veto on an option.
// On BallotPrivacySealedPaillier Accords, if the actor has already submitted a
// SealedBallot, DissentRandomness must open their recorded DissentCT == E(1; r)
// for OptionID so a vetoer cannot secretly approve or abstain on the same option.
type VetoPayload struct {
	OptionID          string   `json:"option_id"`
	ReasonHash        string   `json:"reason_hash"`
	EvidenceIDs       []string `json:"evidence_ids,omitempty"`
	DissentRandomness []byte   `json:"dissent_randomness,omitempty"`
}

// ResolvePayload triggers deterministic collective resolution at [VoteByHeight, ResolveByHeight).
type ResolvePayload struct {
	ReasonHash  string            `json:"reason_hash"`
	SealedTally *SealedTallyProof `json:"sealed_tally,omitempty"`
}

// ExpirePayload closes an unresolved Accord at height >= ResolveByHeight.
type ExpirePayload struct {
	ReasonHash string `json:"reason_hash"`
}

// AccordCommand is one signed, hash-linked transition command for an Accord.
type AccordCommand struct {
	RequestID string          `json:"request_id"`
	AccordID  string          `json:"accord_id"`
	Head      string          `json:"head"`
	Actor     string          `json:"actor"`
	GrantID   string          `json:"grant_id"`
	Scope     string          `json:"scope"`
	Action    string          `json:"action"`
	Height    uint64          `json:"height"`
	Propose   *ProposePayload `json:"propose,omitempty"`
	Attest    *AttestPayload  `json:"attest,omitempty"`
	Vote      *VotePayload    `json:"vote,omitempty"`
	Veto      *VetoPayload    `json:"veto,omitempty"`
	Resolve   *ResolvePayload `json:"resolve,omitempty"`
	Expire    *ExpirePayload  `json:"expire,omitempty"`
}

// AccordEvent pairs a signed command with its domain-separated receipt hash.
type AccordEvent struct {
	Command     AccordCommand `json:"command"`
	Signature   []byte        `json:"signature"`
	ReceiptHash string        `json:"receipt_hash"`
}

// AccordBundle is a self-contained offline-verifiable deliberation proof.
type AccordBundle struct {
	Spec   AccordSpec    `json:"spec"`
	Events []AccordEvent `json:"events,omitempty"`
}

// RecordedOption pairs a candidate option with optional dynamic proposal provenance.
type RecordedOption struct {
	Option           AccordOption `json:"option"`
	ProposedBy       string       `json:"proposed_by,omitempty"`
	ProposedAtHeight uint64       `json:"proposed_at_height,omitempty"`
}

// RecordedVote preserves one participant's verified ballot and rationale digest.
type RecordedVote struct {
	Actor         string         `json:"actor"`
	GrantID       string         `json:"grant_id"`
	OptionID      string         `json:"option_id"`
	Position      BallotPosition `json:"position"`
	Weight        uint64         `json:"weight"`
	DomainRoles   []string       `json:"domain_roles,omitempty"`
	RationaleHash string         `json:"rationale_hash"`
	Height        uint64         `json:"height"`
	ReceiptHash   string         `json:"receipt_hash"`
}

// RecordedVeto preserves one participant's verified veto, reason digest, and cited evidence.
type RecordedVeto struct {
	Actor       string   `json:"actor"`
	GrantID     string   `json:"grant_id"`
	OptionID    string   `json:"option_id"`
	DomainRoles []string `json:"domain_roles,omitempty"`
	ReasonHash  string   `json:"reason_hash"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	Height      uint64   `json:"height"`
	ReceiptHash string   `json:"receipt_hash"`
}

// AccordView is a detached canonical projection of an Accord's current state.
type AccordView struct {
	ID               string                 `json:"id"`
	Head             string                 `json:"head"`
	Phase            AccordPhase            `json:"phase"`
	Height           uint64                 `json:"height"`
	AllowProposals   bool                   `json:"allow_proposals,omitempty"`
	ProposalByHeight uint64                 `json:"proposal_by_height,omitempty"`
	VoteByHeight     uint64                 `json:"vote_by_height"`
	ResolveByHeight  uint64                 `json:"resolve_by_height"`
	Options          []RecordedOption       `json:"options,omitempty"`
	Evidence         []VerifiedEvidenceFact `json:"evidence,omitempty"`
	Votes            []RecordedVote         `json:"votes,omitempty"`
	SealedBallots    []RecordedSealedBallot `json:"sealed_ballots,omitempty"`
	Vetoes           []RecordedVeto         `json:"vetoes,omitempty"`
	Outcome          *AccordOutcome         `json:"outcome,omitempty"`
}

// StageAt reports the active height stage or terminal phase of v at height.
func (v AccordView) StageAt(height uint64) string {
	if v.Phase != AccordPhaseOpen {
		return string(v.Phase)
	}
	if height == 0 {
		return "invalid"
	}
	if v.AllowProposals && height < v.ProposalByHeight {
		return "proposing"
	}
	if height < v.VoteByHeight {
		return "voting"
	}
	if height < v.ResolveByHeight {
		return "resolving"
	}
	return "expirable"
}

// Accord is a local, deterministic, authenticated collective deliberation engine.
type accordActorReqKey struct {
	actor     string
	requestID string
}

type accordSeenCommand struct {
	cmdHash     string
	receiptHash string
	signature   []byte
}

type accordEventsHasher struct {
	accordID    string
	hasher      hash.Hash // SHA-256 prefix state up to right before trailing "]}" when count > 0
	count       int
	digestCache string
}

func newAccordEventsHasher(accordID string) accordEventsHasher {
	return accordEventsHasher{
		accordID:    accordID,
		count:       0,
		digestCache: accordEventsDigest(accordID, nil),
	}
}

func (h accordEventsHasher) clone() accordEventsHasher {
	out := accordEventsHasher{
		accordID:    h.accordID,
		count:       h.count,
		digestCache: h.digestCache,
	}
	if h.hasher != nil {
		if cloner, ok := h.hasher.(hash.Cloner); ok {
			if cloned, err := cloner.Clone(); err == nil {
				out.hasher = cloned
			}
		}
	}
	return out
}

func (h *accordEventsHasher) appendEvent(ev AccordEvent, allEvents []AccordEvent) {
	if h.count == 0 {
		raw, err := json.Marshal(struct {
			Domain   string        `json:"domain"`
			AccordID string        `json:"accord_id"`
			Events   []AccordEvent `json:"events,omitempty"`
		}{
			Domain:   AccordEventsHashDomain,
			AccordID: h.accordID,
			Events:   []AccordEvent{ev},
		})
		if err != nil || !bytes.HasSuffix(raw, []byte("]}")) {
			h.hasher = nil
			h.count = len(allEvents)
			h.digestCache = accordEventsDigest(h.accordID, allEvents)
			return
		}
		s := sha256.New()
		_, _ = s.Write(raw[:len(raw)-2])
		h.hasher = s
		h.count = 1
		sum := sha256.Sum256(raw)
		h.digestCache = hex.EncodeToString(sum[:])
		return
	}
	if h.hasher == nil {
		h.count = len(allEvents)
		h.digestCache = accordEventsDigest(h.accordID, allEvents)
		return
	}
	evRaw, err := json.Marshal(ev)
	if err != nil {
		h.hasher = nil
		h.count = len(allEvents)
		h.digestCache = accordEventsDigest(h.accordID, allEvents)
		return
	}
	_, _ = h.hasher.Write([]byte{','})
	_, _ = h.hasher.Write(evRaw)
	h.count++
	if cloner, ok := h.hasher.(hash.Cloner); ok {
		if cloned, err := cloner.Clone(); err == nil {
			_, _ = cloned.Write([]byte("]}"))
			h.digestCache = hex.EncodeToString(cloned.Sum(nil))
			return
		}
	}
	h.hasher = nil
	h.digestCache = accordEventsDigest(h.accordID, allEvents)
}

// Hosts supply authoritative monotone heights; Accord is not a distributed consensus engine.
type Accord struct {
	mu              sync.Mutex
	spec            AccordSpec
	events          []AccordEvent
	view            AccordView
	evidenceByID    map[string]EvidenceSlot
	roleVoterCount  map[string]uint64
	roleVoterWeight map[string]uint64
	sealedPub       *he.Paillier
	seenCmds        map[accordActorReqKey]accordSeenCommand
	eventsHasher    accordEventsHasher
}

// NewAccord validates and initializes a new Accord from spec.
func NewAccord(spec AccordSpec) (*Accord, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	spec = cloneAccordSpec(spec)
	id := spec.ID()

	evidenceByID := make(map[string]EvidenceSlot, len(spec.Evidence))
	for _, slot := range spec.Evidence {
		evidenceByID[slot.ID] = slot
	}
	roleVoterCount := make(map[string]uint64)
	roleVoterWeight := make(map[string]uint64)
	for _, g := range spec.Roles {
		if hasAccordPermission(g, AccordPermitVote) {
			for _, dr := range g.DomainRoles {
				roleVoterCount[dr]++
				roleVoterWeight[dr] += g.Weight
			}
		}
	}

	var opts []RecordedOption
	if len(spec.Options) > 0 {
		opts = make([]RecordedOption, len(spec.Options))
		for i, o := range spec.Options {
			opts[i] = RecordedOption{Option: cloneAccordOption(o)}
		}
		sortRecordedOptions(opts)
	}

	view := AccordView{
		ID:               id,
		Head:             id,
		Phase:            AccordPhaseOpen,
		AllowProposals:   spec.AllowProposals,
		ProposalByHeight: spec.ProposalByHeight,
		VoteByHeight:     spec.VoteByHeight,
		ResolveByHeight:  spec.ResolveByHeight,
		Options:          opts,
	}
	return &Accord{
		spec:            spec,
		view:            view,
		evidenceByID:    evidenceByID,
		roleVoterCount:  roleVoterCount,
		roleVoterWeight: roleVoterWeight,
		seenCmds:        make(map[accordActorReqKey]accordSeenCommand),
		eventsHasher:    newAccordEventsHasher(id),
	}, nil
}

// SignAccordCommand validates UTF-8, shape, and size of cmd before signing it
// under AccordCommandDomain.
func SignAccordCommand(id Identity, cmd AccordCommand) ([]byte, error) {
	if _, err := id.Public(); err != nil {
		return nil, err
	}
	if !validAccordCommandStrings(cmd) || !accordCommandShape(cmd) {
		return nil, ErrAccordSpec
	}
	if err := checkAccordCommandSize(cmd); err != nil {
		return nil, err
	}
	return Sign(id, AccordCommandDomain, cmd), nil
}

// View returns a detached copy of the current canonical AccordView.
func (a *Accord) View() AccordView {
	a.mu.Lock()
	defer a.mu.Unlock()
	return cloneAccordView(a.view)
}

// Bundle returns a detached portable offline-verifiable AccordBundle.
func (a *Accord) Bundle() AccordBundle {
	a.mu.Lock()
	defer a.mu.Unlock()
	return AccordBundle{
		Spec:   cloneAccordSpec(a.spec),
		Events: cloneAccordEvents(a.events),
	}
}

// restoreSnapshotState installs pre-validated snapshot events and view onto an
// Accord freshly constructed by NewAccord(spec). Callers must have validated
// events and view against a.spec via restoreAccordFromSnapshot.
func (a *Accord) restoreSnapshotState(events []AccordEvent, view AccordView) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = events
	a.view = view
	a.seenCmds = nil
	a.eventsHasher = accordEventsHasher{}
}

func (a *Accord) ensureSeenCmdsLocked() {
	if a.seenCmds != nil {
		return
	}
	m := make(map[accordActorReqKey]accordSeenCommand, len(a.events))
	for _, e := range a.events {
		m[accordActorReqKey{actor: e.Command.Actor, requestID: e.Command.RequestID}] = accordSeenCommand{
			cmdHash:     Hash(e.Command),
			receiptHash: e.ReceiptHash,
			signature:   e.Signature,
		}
	}
	a.seenCmds = m
}

func (a *Accord) ensureEventsHasherSyncedLocked() {
	if a.eventsHasher.accordID == a.view.ID && a.eventsHasher.count == len(a.events) && a.eventsHasher.digestCache != "" {
		return
	}
	h := newAccordEventsHasher(a.view.ID)
	for i := range a.events {
		h.appendEvent(a.events[i], a.events[:i+1])
	}
	a.eventsHasher = h
}

func (a *Accord) eventsDigestLocked() string {
	a.ensureEventsHasherSyncedLocked()
	return a.eventsHasher.digestCache
}

// EvaluateGuards evaluates every registered option's evidence guard against
// currently attested facts, sorted canonically by OptionID.
func (a *Accord) EvaluateGuards() []OptionGuardStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.view.Options) == 0 {
		return nil
	}
	facts := factsMapFromSlice(a.view.Evidence)
	out := make([]OptionGuardStatus, len(a.view.Options))
	for i, ro := range a.view.Options {
		out[i] = evaluateOptionGuard(ro.Option, facts)
	}
	return out
}

// Prepare builds a command skeleton bound to the Accord's current ID and Head.
func (a *Accord) Prepare(actor, grant, scope, action, requestID string, height uint64) AccordCommand {
	a.mu.Lock()
	defer a.mu.Unlock()
	return AccordCommand{
		RequestID: requestID,
		AccordID:  a.view.ID,
		Head:      a.view.Head,
		Actor:     actor,
		GrantID:   grant,
		Scope:     scope,
		Action:    action,
		Height:    height,
	}
}

// Apply verifies identity, signature, role authorization, height window, and
// payload invariants before atomically committing the command. Exact signed
// (Actor, RequestID) retries return the original receipt even after completion.
func (a *Accord) Apply(cmd AccordCommand, signature []byte, height uint64) (string, error) {
	return a.applyWithOptions(cmd, signature, height, 0, nil)
}

func (a *Accord) applyWithOptions(cmd AccordCommand, signature []byte, height uint64, workers int, deferred *[]sealedCheckTask) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// 1. Recursive UTF-8 + NUL/control validation BEFORE any JSON marshal/len/Hash.
	if !validAccordCommandStrings(cmd) {
		return "", ErrAccordSpec
	}
	// 2. Shape + RequestID + Height > 0.
	if !accordCommandShape(cmd) {
		return "", ErrAccordSpec
	}
	// 3. Serialized JSON byte bound.
	if err := checkAccordCommandSize(cmd); err != nil {
		return "", err
	}
	// 4. Explicit typed deep clone of cmd (preserves nil vs [] on embedded structs).
	cmd = cloneAccordCommand(cmd)

	// 5. Actor lookup -> Ed25519 signature length & verification -> AccordID check.
	actor, ok := a.public(cmd.Actor)
	if !ok {
		return "", ErrAccordAuthority
	}
	if len(signature) != ed25519.SignatureSize {
		return "", errors.New("invalid signature")
	}
	sig := slices.Clone(signature)
	if err := Verify(actor, AccordCommandDomain, cmd, sig); err != nil {
		return "", err
	}
	if cmd.AccordID != a.view.ID {
		return "", ErrAccordStale
	}

	// 6. Exact signed (Actor, RequestID) retry lookup before stale/terminal checks.
	cmdHash := Hash(cmd)
	a.ensureSeenCmdsLocked()
	key := accordActorReqKey{actor: cmd.Actor, requestID: cmd.RequestID}
	if prev, ok := a.seenCmds[key]; ok {
		if prev.cmdHash == cmdHash && bytes.Equal(prev.signature, sig) {
			return prev.receiptHash, nil
		}
		return "", ErrOperationConflict
	}

	// 7. Stale head or non-monotone / mismatched height.
	if cmd.Head != a.view.Head || cmd.Height != height || height == 0 || height < a.view.Height {
		return "", ErrAccordStale
	}

	// 8. Phase & event cap.
	if a.view.Phase != AccordPhaseOpen || uint32(len(a.events)) >= a.spec.MaxEvents {
		return "", ErrAccordPhase
	}

	// 9. Grant authorization (scope, actor, permission, expiry).
	grant, err := a.authorize(cmd, height)
	if err != nil {
		return "", err
	}

	// 10. Action window, payload validation, and atomic commit on a cloned view.
	receipt := accordReceiptHash(a.view.ID, cmd, sig)
	v := cloneAccordView(a.view)

	switch cmd.Action {
	case "propose":
		if !a.spec.AllowProposals || height >= a.spec.ProposalByHeight || len(v.Options) >= maxAccordOptions {
			return "", ErrAccordPhase
		}
		opt := cmd.Propose.Option
		if err := validateAccordOption(opt, a.evidenceByID, a.roleVoterCount, a.roleVoterWeight); err != nil {
			return "", err
		}
		for _, existing := range v.Options {
			if existing.Option.ID == opt.ID {
				return "", ErrAccordSpec
			}
		}
		v.Options = append(v.Options, RecordedOption{
			Option:           cloneAccordOption(opt),
			ProposedBy:       cmd.Actor,
			ProposedAtHeight: height,
		})
		sortRecordedOptions(v.Options)

	case "attest":
		if height >= a.spec.VoteByHeight {
			return "", ErrAccordPhase
		}
		slot, exists := a.evidenceByID[cmd.Attest.EvidenceID]
		if !exists {
			return "", ErrAccordEvidence
		}
		for _, existing := range v.Evidence {
			if existing.EvidenceID == slot.ID {
				return "", ErrAccordPhase
			}
		}
		if slot.RequiredAttester != "" && cmd.Actor != slot.RequiredAttester {
			return "", ErrAccordAuthority
		}
		fact, err := verifyAttestEvidence(slot, *cmd.Attest, cmd.Actor, height)
		if err != nil {
			return "", err
		}
		v.Evidence = append(v.Evidence, fact)
		sortVerifiedEvidenceFacts(v.Evidence)

	case "vote":
		if height < a.spec.ProposalByHeight || height >= a.spec.VoteByHeight {
			return "", ErrAccordPhase
		}
		if a.spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier {
			if err := a.applySealedVoteWithOptions(&v, cmd, grant, height, receipt, workers, deferred); err != nil {
				return "", err
			}
			break
		}
		vp := cmd.Vote
		if vp.Sealed != nil {
			return "", ErrAccordSpec
		}
		if !validAccordID(vp.OptionID) || !allowedBallotPosition(vp.Position) || !protocolHash(vp.RationaleHash) {
			return "", ErrAccordSpec
		}
		if !hasRecordedOption(v.Options, vp.OptionID) {
			return "", ErrAccordPhase
		}
		for _, existing := range v.Votes {
			if existing.Actor == cmd.Actor && existing.OptionID == vp.OptionID {
				return "", ErrAccordEquivocation
			}
			if a.spec.Rules.BallotMode == BallotSingleChoice && vp.Position == BallotApprove &&
				existing.Actor == cmd.Actor && existing.Position == BallotApprove {
				return "", ErrAccordEquivocation
			}
		}
		if vp.Position == BallotApprove || vp.Position == BallotAbstain {
			for _, existingVeto := range v.Vetoes {
				if existingVeto.Actor == cmd.Actor && existingVeto.OptionID == vp.OptionID {
					return "", ErrAccordEquivocation
				}
			}
		}
		var roles []string
		if len(grant.DomainRoles) > 0 {
			roles = slices.Clone(grant.DomainRoles)
			slices.Sort(roles)
		}
		v.Votes = append(v.Votes, RecordedVote{
			Actor:         cmd.Actor,
			GrantID:       cmd.GrantID,
			OptionID:      vp.OptionID,
			Position:      vp.Position,
			Weight:        grant.Weight,
			DomainRoles:   roles,
			RationaleHash: vp.RationaleHash,
			Height:        height,
			ReceiptHash:   receipt,
		})
		sortRecordedVotes(v.Votes)

	case "veto":
		if height < a.spec.ProposalByHeight || height >= a.spec.VoteByHeight {
			return "", ErrAccordPhase
		}
		if a.spec.Rules.Veto.Mode == VetoDisabled {
			return "", ErrAccordAuthority
		}
		if len(a.spec.Rules.Veto.AllowedDomainRoles) > 0 && !slicesIntersect(grant.DomainRoles, a.spec.Rules.Veto.AllowedDomainRoles) {
			return "", ErrAccordAuthority
		}
		vp := cmd.Veto
		if !validAccordID(vp.OptionID) || !protocolHash(vp.ReasonHash) ||
			!uniqueStrings(vp.EvidenceIDs, maxAccordVetoEvidence, validAccordID) {
			return "", ErrAccordSpec
		}
		if !hasRecordedOption(v.Options, vp.OptionID) {
			return "", ErrAccordPhase
		}
		for _, existingVeto := range v.Vetoes {
			if existingVeto.Actor == cmd.Actor && existingVeto.OptionID == vp.OptionID {
				return "", ErrAccordEquivocation
			}
		}
		if a.spec.Rules.BallotPrivacy != BallotPrivacySealedPaillier {
			if len(vp.DissentRandomness) != 0 {
				return "", ErrAccordSpec
			}
			for _, existingVote := range v.Votes {
				if existingVote.Actor == cmd.Actor && existingVote.OptionID == vp.OptionID &&
					(existingVote.Position == BallotApprove || existingVote.Position == BallotAbstain) {
					return "", ErrAccordEquivocation
				}
			}
		} else {
			if err := a.verifySealedVetoConsistency(v, cmd.Actor, vp.OptionID, vp.DissentRandomness, deferred); err != nil {
				return "", err
			}
		}
		var priorVetoes uint32
		for _, existingVeto := range v.Vetoes {
			if existingVeto.Actor == cmd.Actor {
				priorVetoes++
			}
		}
		if priorVetoes >= a.spec.Rules.Veto.MaxVetoesPerActor {
			return "", ErrAccordAuthority
		}
		if a.spec.Rules.Veto.RequireEvidence && len(vp.EvidenceIDs) == 0 {
			return "", ErrAccordEvidence
		}
		attested := factsMapFromSlice(v.Evidence)
		for _, evID := range vp.EvidenceIDs {
			if _, ok := attested[evID]; !ok {
				return "", ErrAccordEvidence
			}
		}
		var roles []string
		if len(grant.DomainRoles) > 0 {
			roles = slices.Clone(grant.DomainRoles)
			slices.Sort(roles)
		}
		var evIDs []string
		if len(vp.EvidenceIDs) > 0 {
			evIDs = slices.Clone(vp.EvidenceIDs)
			slices.Sort(evIDs)
		}
		v.Vetoes = append(v.Vetoes, RecordedVeto{
			Actor:       cmd.Actor,
			GrantID:     cmd.GrantID,
			OptionID:    vp.OptionID,
			DomainRoles: roles,
			ReasonHash:  vp.ReasonHash,
			EvidenceIDs: evIDs,
			Height:      height,
			ReceiptHash: receipt,
		})
		sortRecordedVetoes(v.Vetoes)

	case "resolve":
		if height < a.spec.VoteByHeight || height >= a.spec.ResolveByHeight {
			return "", ErrAccordPhase
		}
		if !protocolHash(cmd.Resolve.ReasonHash) {
			return "", ErrAccordSpec
		}
		if a.spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier {
			outcome, err := a.applySealedResolveWithWorkers(v, cmd, height, workers)
			if err != nil {
				return "", err
			}
			v.Outcome = &outcome
			v.Phase = outcome.Phase
			break
		}
		if cmd.Resolve.SealedTally != nil {
			return "", ErrAccordSpec
		}
		outcome := evaluateAccordOutcome(a.spec, v, cmd.Actor, height, cmd.Resolve.ReasonHash)
		v.Outcome = &outcome
		v.Phase = outcome.Phase

	case "expire":
		if height < a.spec.ResolveByHeight {
			return "", ErrAccordPhase
		}
		if !protocolHash(cmd.Expire.ReasonHash) {
			return "", ErrAccordSpec
		}
		outcome := evaluateExpiredOutcome(a.spec, v, cmd.Actor, height, cmd.Expire.ReasonHash)
		v.Outcome = &outcome
		v.Phase = AccordPhaseExpired

	default:
		return "", ErrAccordPhase
	}

	v.Head = receipt
	v.Height = height
	a.ensureEventsHasherSyncedLocked()
	ev := AccordEvent{
		Command:     cmd,
		Signature:   sig,
		ReceiptHash: receipt,
	}
	a.events = append(a.events, ev)
	a.seenCmds[key] = accordSeenCommand{
		cmdHash:     cmdHash,
		receiptHash: receipt,
		signature:   sig,
	}
	a.eventsHasher.appendEvent(ev, a.events)
	a.view = v
	return receipt, nil
}

func accordReceiptHash(accordID string, cmd AccordCommand, sig []byte) string {
	return Hash(struct {
		Domain    string        `json:"domain"`
		AccordID  string        `json:"accord_id"`
		Command   AccordCommand `json:"command"`
		Signature []byte        `json:"signature"`
	}{AccordReceiptHashDomain, accordID, cmd, sig})
}

func (a *Accord) public(actor string) (Public, bool) {
	for _, p := range a.spec.Participants {
		if p.ID() == actor {
			return p, true
		}
	}
	return Public{}, false
}

func accordActionPermission(action string) AccordPermission {
	switch action {
	case "propose":
		return AccordPermitPropose
	case "attest":
		return AccordPermitAttest
	case "vote":
		return AccordPermitVote
	case "veto":
		return AccordPermitVeto
	case "resolve", "expire":
		return AccordPermitResolve
	default:
		return ""
	}
}

func allowedAccordPermission(p AccordPermission) bool {
	switch p {
	case AccordPermitPropose, AccordPermitAttest, AccordPermitVote, AccordPermitVeto, AccordPermitResolve:
		return true
	default:
		return false
	}
}

func hasAccordPermission(g AccordRoleGrant, p AccordPermission) bool {
	for _, perm := range g.Permissions {
		if perm == p {
			return true
		}
	}
	return false
}

func (a *Accord) authorize(cmd AccordCommand, height uint64) (AccordRoleGrant, error) {
	perm := accordActionPermission(cmd.Action)
	if perm == "" || cmd.Scope != a.spec.Scope {
		return AccordRoleGrant{}, ErrAccordAuthority
	}
	for _, g := range a.spec.Roles {
		if g.ID != cmd.GrantID || g.Actor != cmd.Actor || g.Scope != cmd.Scope || !hasAccordPermission(g, perm) {
			continue
		}
		if cmd.Action == "expire" {
			if height >= a.spec.ResolveByHeight && g.ExpiresAtHeight == a.spec.ResolveByHeight {
				return g, nil
			}
			return AccordRoleGrant{}, ErrAccordAuthority
		}
		if height < g.ExpiresAtHeight {
			return g, nil
		}
	}
	return AccordRoleGrant{}, ErrAccordAuthority
}

func slicesIntersect(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func hasRecordedOption(opts []RecordedOption, id string) bool {
	for _, ro := range opts {
		if ro.Option.ID == id {
			return true
		}
	}
	return false
}

func sortRecordedOptions(opts []RecordedOption) {
	slices.SortFunc(opts, func(a, b RecordedOption) int {
		return strings.Compare(a.Option.ID, b.Option.ID)
	})
}

func sortVerifiedEvidenceFacts(facts []VerifiedEvidenceFact) {
	slices.SortFunc(facts, func(a, b VerifiedEvidenceFact) int {
		return strings.Compare(a.EvidenceID, b.EvidenceID)
	})
}

func sortRecordedVotes(votes []RecordedVote) {
	slices.SortFunc(votes, func(a, b RecordedVote) int {
		if c := strings.Compare(a.OptionID, b.OptionID); c != 0 {
			return c
		}
		return strings.Compare(a.Actor, b.Actor)
	})
}

func sortRecordedVetoes(vetoes []RecordedVeto) {
	slices.SortFunc(vetoes, func(a, b RecordedVeto) int {
		if c := strings.Compare(a.OptionID, b.OptionID); c != 0 {
			return c
		}
		return strings.Compare(a.Actor, b.Actor)
	})
}
