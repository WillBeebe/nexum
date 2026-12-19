package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

	accordSignMsgPrefix = "nex-example/v1/" + AccordCommandDomain + "/"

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

const (
	accordSharedOptions uint8 = 1 << iota
	accordSharedEvidence
	accordSharedVotes
	accordSharedSealedBallots
	accordSharedVetoes
	accordSharedVoteSpans
	accordSharedVoteBuf
	accordSharedAll = accordSharedOptions | accordSharedEvidence | accordSharedVotes |
		accordSharedSealedBallots | accordSharedVetoes | accordSharedVoteSpans | accordSharedVoteBuf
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
	BindingProtocolSpec   BindingKind = "protocol_spec"    // RETIRE-IN-T2: V2 ProtocolSpec binding
	BindingProtocolSpecV3 BindingKind = "protocol_spec_v3" // Native V3 ProtocolSpecV3 binding
	BindingTaskSpec       BindingKind = "task_spec"
	BindingDisposition    BindingKind = "disposition"
)

// OptionBinding commits an option to an enforceable downstream ProtocolSpecV3
// (or legacy V2 ProtocolSpec until t2 retirement), TaskSpec, or policy disposition.
//
// When Kind is BindingDisposition, Disposition accepts all six named
// disposition constants: DispositionContinue, DispositionRetry,
// DispositionRenegotiate, DispositionRefuse, DispositionHold, and
// DispositionRemediate (unlike ReturnRequirements.AllowedDisposition,
// ReturnManifest.Disposition, and GuardDispositionIn, which accept only the
// first four protocol dispositions).
type OptionBinding struct {
	Kind           BindingKind     `json:"kind"`
	ProtocolSpec   *ProtocolSpec   `json:"protocol_spec,omitempty"`    // RETIRE-IN-T2
	ProtocolSpecV3 *ProtocolSpecV3 `json:"protocol_spec_v3,omitempty"` // Native V3
	TaskSpec       *TaskSpec       `json:"task_spec,omitempty"`
	Disposition    string          `json:"disposition,omitempty"`
	ActionHash     string          `json:"action_hash,omitempty"`
	ParametersHash string          `json:"parameters_hash,omitempty"`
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
	case BindingProtocolSpecV3:
		d, err := b.ProtocolSpecV3.Digest()
		if err != nil {
			return ""
		}
		return d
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

// AttestPayload supplies a pinned upstream V3 TaskHandoffV3 or
// ProtocolV3EvidenceBundle proof (or legacy V2 payloads until t2 retirement).
type AttestPayload struct {
	EvidenceID string                    `json:"evidence_id"`
	Handoff    *TaskHandoff              `json:"handoff,omitempty"`     // RETIRE-IN-T2
	Protocol   *ProtocolBundle           `json:"protocol,omitempty"`    // RETIRE-IN-T2
	HandoffV3  *TaskHandoffV3            `json:"handoff_v3,omitempty"`  // Native V3
	ProtocolV3 *ProtocolV3EvidenceBundle `json:"protocol_v3,omitempty"` // Native V3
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
	cmdHash     [sha256.Size]byte
	receiptHash string
	signature   []byte
}

var jsonCloseArrayObj = []byte("]}")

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
	s := getAccordDigestScratch()
	cmdRaw, err := appendAccordCommandJSON(s.buf[:0], ev.Command)
	if err != nil {
		putAccordDigestScratch(s)
		h.hasher = nil
		h.count = len(allEvents)
		h.digestCache = accordEventsDigest(h.accordID, allEvents)
		return
	}
	s.buf = cmdRaw
	h.appendEventRaw(cmdRaw, ev.Signature, ev.ReceiptHash, allEvents)
	putAccordDigestScratch(s)
}

func (h *accordEventsHasher) appendEventRaw(cmdRaw, sig []byte, receiptHash string, allEvents []AccordEvent) {
	s := getAccordDigestScratch()
	defer putAccordDigestScratch(s)

	if h.count == 0 {
		h.hasher = sha256.New()
		s.buf = append(s.buf, "{\"domain\":\"accord-events/v1\",\"accord_id\":"...)
		s.buf = appendJSONString(s.buf, h.accordID)
		s.buf = append(s.buf, ",\"events\":["...)
		_, _ = h.hasher.Write(s.buf)
		s.buf = s.buf[:0]
	} else if h.hasher == nil {
		h.count = len(allEvents)
		h.digestCache = ""
		return
	} else {
		s.buf = append(s.buf, ',')
	}

	s.buf = append(s.buf, "{\"command\":"...)
	_, _ = h.hasher.Write(s.buf)
	s.buf = s.buf[:0]
	_, _ = h.hasher.Write(cmdRaw)
	s.buf = append(s.buf, ",\"signature\":"...)
	s.buf = appendJSONBytes(s.buf, sig)
	s.buf = append(s.buf, ",\"receipt_hash\":"...)
	s.buf = appendJSONString(s.buf, receiptHash)
	s.buf = append(s.buf, '}')
	_, _ = h.hasher.Write(s.buf)
	s.buf = s.buf[:0]

	h.count++
	h.digestCache = ""
}

func (h *accordEventsHasher) digest(allEvents []AccordEvent) string {
	if h.digestCache != "" {
		return h.digestCache
	}
	if h.count == 0 {
		h.digestCache = accordEventsDigest(h.accordID, nil)
		return h.digestCache
	}
	if h.hasher != nil {
		s := getAccordDigestScratch()
		if ba, ok := h.hasher.(encoding.BinaryAppender); ok {
			if bu, ok2 := s.h.(encoding.BinaryUnmarshaler); ok2 {
				if state, err := ba.AppendBinary(s.stateBuf[:0]); err == nil {
					s.stateBuf = state
					if err := bu.UnmarshalBinary(state); err == nil {
						s.buf = append(s.buf, ']', '}')
						h.digestCache = s.sumHex()
						putAccordDigestScratch(s)
						return h.digestCache
					}
				}
			}
		}
		if cloner, ok := h.hasher.(hash.Cloner); ok {
			if cloned, err := cloner.Clone(); err == nil {
				_, _ = cloned.Write(jsonCloseArrayObj)
				sum := cloned.Sum(s.sumBuf[:0])
				hex.Encode(s.hexBuf[:], sum)
				h.digestCache = string(s.hexBuf[:])
				putAccordDigestScratch(s)
				return h.digestCache
			}
		}
		putAccordDigestScratch(s)
	}
	h.hasher = nil
	h.digestCache = accordEventsDigest(h.accordID, allEvents)
	return h.digestCache
}

// Hosts supply authoritative monotone heights; Accord is not a distributed consensus engine.
type Accord struct {
	mu                sync.Mutex
	spec              AccordSpec
	events            []AccordEvent
	view              AccordView
	participantsByID  map[string]int
	rolesByID         map[string]int
	grantSortedRoles  [][]string
	evidenceByID      map[string]EvidenceSlot
	roleVoterCount    map[string]uint64
	roleVoterWeight   map[string]uint64
	sealedPub         *he.Paillier
	seenCmds          map[accordActorReqKey]accordSeenCommand
	approvedActors    map[string]struct{}
	eventsHasher      accordEventsHasher
	sharedSlices      uint8
	optionsJSON       []byte
	evidenceJSON      []byte
	sealedBallotsJSON []byte
	vetoesJSON        []byte
	voteJSONBuf       []byte
	voteJSONSpans     []accordByteSpan
}

// NewAccord validates and initializes a new Accord from spec.
func NewAccord(spec AccordSpec) (*Accord, error) {
	idx, err := spec.validateAndIndex(true)
	if err != nil {
		return nil, err
	}
	spec = cloneAccordSpec(spec)
	id := idx.specID

	grantSortedRoles := make([][]string, len(spec.Roles))
	totalSortedDR := 0
	for _, g := range spec.Roles {
		totalSortedDR += len(g.DomainRoles)
	}
	if totalSortedDR > 0 {
		sortedDRSlab := make([]string, totalSortedDR)
		off := 0
		for i, g := range spec.Roles {
			if n := len(g.DomainRoles); n > 0 {
				dst := sortedDRSlab[off : off+n : off+n]
				copy(dst, g.DomainRoles)
				slices.Sort(dst)
				grantSortedRoles[i] = dst
				off += n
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
		spec:             spec,
		view:             view,
		participantsByID: idx.participantsByID,
		rolesByID:        idx.rolesByID,
		grantSortedRoles: grantSortedRoles,
		evidenceByID:     idx.evidenceByID,
		roleVoterCount:   idx.roleVoterCount,
		roleVoterWeight:  idx.roleVoterWeight,
		seenCmds:         make(map[accordActorReqKey]accordSeenCommand),
		eventsHasher:     newAccordEventsHasher(id),
	}, nil
}

// SignAccordCommand validates UTF-8, shape, and size of cmd before signing it
// under AccordCommandDomain.
func SignAccordCommand(id Identity, cmd AccordCommand) ([]byte, error) {
	if _, err := id.Public(); err != nil {
		return nil, err
	}
	if !validAccordCommandStrings(cmd) {
		return nil, fmt.Errorf("%w: invalid UTF-8 or control character in AccordCommand", ErrAccordSpec)
	}
	if err := validateAccordCommandShape(cmd); err != nil {
		return nil, err
	}
	s := getAccordDigestScratch()
	defer putAccordDigestScratch(s)
	raw, err := appendAccordCommandJSON(s.buf[:0], cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to encode AccordCommand: %v", ErrAccordSpec, err)
	}
	s.buf = raw
	if limit := accordCommandSizeLimit(cmd); len(raw) > limit {
		return nil, fmt.Errorf("%w: encoded %q AccordCommand size (%d) exceeds limit %d bytes", ErrAccordSpec, cmd.Action, len(raw), limit)
	}
	cmdHash := sha256.Sum256(raw)
	var signMsg [len(accordSignMsgPrefix) + sha256.Size*2]byte
	copy(signMsg[:], accordSignMsgPrefix)
	hex.Encode(signMsg[len(accordSignMsgPrefix):], cmdHash[:])
	return ed25519.Sign(id.Signing, signMsg[:]), nil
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
	a.approvedActors = nil
	a.eventsHasher = accordEventsHasher{}
	a.sharedSlices = 0
	a.optionsJSON = nil
	a.evidenceJSON = nil
	a.sealedBallotsJSON = nil
	a.vetoesJSON = nil
	a.voteJSONBuf = nil
	a.voteJSONSpans = nil
}

func (a *Accord) cowViewLocked() AccordView {
	v := a.view
	if len(v.Options) > 0 {
		v.Options = v.Options[:len(v.Options):len(v.Options)]
		a.sharedSlices |= accordSharedOptions
	}
	if len(v.Evidence) > 0 {
		v.Evidence = v.Evidence[:len(v.Evidence):len(v.Evidence)]
		a.sharedSlices |= accordSharedEvidence
	}
	if len(v.Votes) > 0 {
		v.Votes = v.Votes[:len(v.Votes):len(v.Votes)]
		a.sharedSlices |= accordSharedVotes
	}
	if len(v.SealedBallots) > 0 {
		v.SealedBallots = v.SealedBallots[:len(v.SealedBallots):len(v.SealedBallots)]
		a.sharedSlices |= accordSharedSealedBallots
	}
	if len(v.Vetoes) > 0 {
		v.Vetoes = v.Vetoes[:len(v.Vetoes):len(v.Vetoes)]
		a.sharedSlices |= accordSharedVetoes
	}
	return v
}

func (a *Accord) snapshotDigestLocked(snap accordSnapshot) string {
	if len(a.view.Options) > 0 && a.optionsJSON == nil {
		b, err := json.Marshal(a.view.Options)
		if err != nil {
			panic(err)
		}
		a.optionsJSON = b
	}
	if len(a.view.Evidence) > 0 && a.evidenceJSON == nil {
		b, err := json.Marshal(a.view.Evidence)
		if err != nil {
			panic(err)
		}
		a.evidenceJSON = b
	}
	if len(a.view.SealedBallots) > 0 && a.sealedBallotsJSON == nil {
		b, err := json.Marshal(a.view.SealedBallots)
		if err != nil {
			panic(err)
		}
		a.sealedBallotsJSON = b
	}
	if len(a.view.Vetoes) > 0 && a.vetoesJSON == nil {
		b, err := json.Marshal(a.view.Vetoes)
		if err != nil {
			panic(err)
		}
		a.vetoesJSON = b
	}
	if len(a.view.Votes) > 0 && len(a.voteJSONSpans) != len(a.view.Votes) {
		buf := make([]byte, 0, len(a.view.Votes)*340)
		spans := make([]accordByteSpan, len(a.view.Votes))
		for i := range a.view.Votes {
			off := uint32(len(buf))
			buf = appendRecordedVoteJSON(buf, a.view.Votes[i])
			spans[i] = accordByteSpan{off: off, len: uint32(len(buf)) - off}
		}
		a.voteJSONBuf = buf
		a.voteJSONSpans = spans
		a.sharedSlices &^= accordSharedVoteSpans | accordSharedVoteBuf
	}
	return computeAccordSnapshotDigest(
		snap,
		a.optionsJSON,
		a.evidenceJSON,
		a.sealedBallotsJSON,
		a.vetoesJSON,
		a.voteJSONBuf,
		a.voteJSONSpans,
	)
}

func (a *Accord) ensureSeenCmdsLocked() {
	if a.seenCmds != nil {
		return
	}
	m := make(map[accordActorReqKey]accordSeenCommand, len(a.events))
	s := getAccordDigestScratch()
	defer putAccordDigestScratch(s)
	for _, e := range a.events {
		raw, err := appendAccordCommandJSON(s.buf[:0], e.Command)
		if err != nil {
			panic(err)
		}
		s.buf = raw
		m[accordActorReqKey{actor: e.Command.Actor, requestID: e.Command.RequestID}] = accordSeenCommand{
			cmdHash:     sha256.Sum256(raw),
			receiptHash: e.ReceiptHash,
			signature:   e.Signature,
		}
	}
	a.seenCmds = m
}

func (a *Accord) ensureApprovedActorsLocked() {
	if a.approvedActors != nil {
		return
	}
	m := make(map[string]struct{}, len(a.view.Votes))
	for i := range a.view.Votes {
		if a.view.Votes[i].Position == BallotApprove {
			m[a.view.Votes[i].Actor] = struct{}{}
		}
	}
	a.approvedActors = m
}

func (a *Accord) ensureEventsHasherSyncedLocked() {
	if a.eventsHasher.accordID == a.view.ID && a.eventsHasher.count == len(a.events) && (a.eventsHasher.hasher != nil || a.eventsHasher.count == 0) {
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
	return a.eventsHasher.digest(a.events)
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
		return "", fmt.Errorf("%w: invalid UTF-8 or control character in AccordCommand", ErrAccordSpec)
	}
	// 2. Shape + RequestID + Height > 0.
	if err := validateAccordCommandShape(cmd); err != nil {
		return "", err
	}
	// 3. Single-pass command serialization + serialized JSON byte bound.
	cmdScratch := getAccordDigestScratch()
	cmdRaw, err := appendAccordCommandJSON(cmdScratch.buf[:0], cmd)
	if err != nil {
		putAccordDigestScratch(cmdScratch)
		return "", fmt.Errorf("%w: failed to encode AccordCommand: %v", ErrAccordSpec, err)
	}
	cmdScratch.buf = cmdRaw
	if limit := accordCommandSizeLimit(cmd); len(cmdRaw) > limit {
		putAccordDigestScratch(cmdScratch)
		return "", fmt.Errorf("%w: encoded %q AccordCommand size (%d) exceeds limit %d bytes", ErrAccordSpec, cmd.Action, len(cmdRaw), limit)
	}
	defer putAccordDigestScratch(cmdScratch)

	// 4. Actor lookup (O(1)) -> Ed25519 signature length & verification -> AccordID check.
	actor, ok := a.public(cmd.Actor)
	if !ok {
		return "", ErrAccordAuthority
	}
	if len(signature) != ed25519.SignatureSize {
		return "", errors.New("invalid signature")
	}
	if err := actor.Validate(); err != nil {
		return "", err
	}
	cmdHash := sha256.Sum256(cmdRaw)
	var verifyMsg [len(accordSignMsgPrefix) + sha256.Size*2]byte
	copy(verifyMsg[:], accordSignMsgPrefix)
	hex.Encode(verifyMsg[len(accordSignMsgPrefix):], cmdHash[:])
	if !ed25519.Verify(actor.Signing, verifyMsg[:], signature) {
		return "", errors.New("invalid signature")
	}
	if cmd.AccordID != a.view.ID {
		return "", ErrAccordStale
	}

	// 5. Exact signed (Actor, RequestID) retry lookup before stale/terminal checks.
	a.ensureSeenCmdsLocked()
	key := accordActorReqKey{actor: cmd.Actor, requestID: cmd.RequestID}
	if prev, ok := a.seenCmds[key]; ok {
		if prev.cmdHash == cmdHash && bytes.Equal(prev.signature, signature) {
			return prev.receiptHash, nil
		}
		return "", ErrOperationConflict
	}

	// 6. Stale head or non-monotone / mismatched height.
	if cmd.Head != a.view.Head || cmd.Height != height || height == 0 || height < a.view.Height {
		return "", ErrAccordStale
	}

	// 7. Phase & event cap.
	if a.view.Phase != AccordPhaseOpen || uint32(len(a.events)) >= a.spec.MaxEvents {
		return "", ErrAccordPhase
	}

	// 8. Grant authorization (O(1) by GrantID: scope, actor, permission, expiry).
	grant, roleIdx, err := a.authorizeWithIndex(cmd, height)
	if err != nil {
		return "", err
	}

	// 9. Explicit typed deep clone of cmd + signature before payload use & storage.
	cmd = cloneAccordCommand(cmd)
	sig := slices.Clone(signature)

	// 10. Action window, payload validation, and atomic CoW commit on only the mutated slice.
	receipt := accordReceiptHashRaw(a.view.ID, cmdRaw, sig)

	switch cmd.Action {
	case "propose":
		if !a.spec.AllowProposals || height >= a.spec.ProposalByHeight || len(a.view.Options) >= maxAccordOptions {
			return "", ErrAccordPhase
		}
		opt := cmd.Propose.Option
		if err := validateAccordOption(opt, a.evidenceByID, a.roleVoterCount, a.roleVoterWeight); err != nil {
			return "", err
		}
		insertIdx, exists := slices.BinarySearchFunc(a.view.Options, opt.ID, func(ro RecordedOption, id string) int {
			return strings.Compare(ro.Option.ID, id)
		})
		if exists {
			return "", fmt.Errorf("%w: duplicate AccordOption.ID %q", ErrAccordSpec, opt.ID)
		}
		newOpt := RecordedOption{
			Option:           cloneAccordOption(opt),
			ProposedBy:       cmd.Actor,
			ProposedAtHeight: height,
		}
		if (a.sharedSlices & accordSharedOptions) != 0 {
			next := make([]RecordedOption, len(a.view.Options)+1)
			copy(next[:insertIdx], a.view.Options[:insertIdx])
			next[insertIdx] = newOpt
			copy(next[insertIdx+1:], a.view.Options[insertIdx:])
			a.view.Options = next
			a.sharedSlices &^= accordSharedOptions
		} else {
			a.view.Options = append(a.view.Options, RecordedOption{})
			copy(a.view.Options[insertIdx+1:], a.view.Options[insertIdx:])
			a.view.Options[insertIdx] = newOpt
		}
		a.optionsJSON = nil

	case "attest":
		if height >= a.spec.VoteByHeight {
			return "", ErrAccordPhase
		}
		slot, exists := a.evidenceByID[cmd.Attest.EvidenceID]
		if !exists {
			return "", ErrAccordEvidence
		}
		insertIdx, already := slices.BinarySearchFunc(a.view.Evidence, slot.ID, func(f VerifiedEvidenceFact, id string) int {
			return strings.Compare(f.EvidenceID, id)
		})
		if already {
			return "", ErrAccordPhase
		}
		if slot.RequiredAttester != "" && cmd.Actor != slot.RequiredAttester {
			return "", ErrAccordAuthority
		}
		fact, err := verifyAttestEvidence(slot, *cmd.Attest, cmd.Actor, height)
		if err != nil {
			return "", err
		}
		if (a.sharedSlices & accordSharedEvidence) != 0 {
			next := make([]VerifiedEvidenceFact, len(a.view.Evidence)+1)
			copy(next[:insertIdx], a.view.Evidence[:insertIdx])
			next[insertIdx] = fact
			copy(next[insertIdx+1:], a.view.Evidence[insertIdx:])
			a.view.Evidence = next
			a.sharedSlices &^= accordSharedEvidence
		} else {
			a.view.Evidence = append(a.view.Evidence, VerifiedEvidenceFact{})
			copy(a.view.Evidence[insertIdx+1:], a.view.Evidence[insertIdx:])
			a.view.Evidence[insertIdx] = fact
		}
		a.evidenceJSON = nil

	case "vote":
		if height < a.spec.ProposalByHeight || height >= a.spec.VoteByHeight {
			return "", ErrAccordPhase
		}
		if a.spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier {
			v := a.view
			if (a.sharedSlices&accordSharedSealedBallots) != 0 && len(a.view.SealedBallots) > 0 {
				sb := make([]RecordedSealedBallot, len(a.view.SealedBallots), len(a.view.SealedBallots)+1)
				copy(sb, a.view.SealedBallots)
				v.SealedBallots = sb
			}
			if err := a.applySealedVoteWithOptions(&v, cmd, grant, height, receipt, workers, deferred); err != nil {
				return "", err
			}
			a.view.SealedBallots = v.SealedBallots
			a.sharedSlices &^= accordSharedSealedBallots
			a.sealedBallotsJSON = nil
			break
		}
		vp := cmd.Vote
		if vp.Sealed != nil {
			return "", fmt.Errorf("%w: VotePayload.Sealed is not allowed when BallotPrivacy is not sealed_paillier", ErrAccordSpec)
		}
		if !validAccordID(vp.OptionID) {
			return "", fmt.Errorf("%w: VotePayload.OptionID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec)
		}
		if !allowedBallotPosition(vp.Position) {
			return "", fmt.Errorf("%w: invalid VotePayload.Position %s (allowed: approve, dissent, abstain)", ErrAccordSpec, shortQuote(string(vp.Position)))
		}
		if !protocolHash(vp.RationaleHash) {
			return "", fmt.Errorf("%w: VotePayload.RationaleHash must be a 64-char lowercase hex SHA-256", ErrAccordSpec)
		}
		if !hasRecordedOption(a.view.Options, vp.OptionID) {
			return "", ErrAccordPhase
		}
		insertIdx, dupVote := slices.BinarySearchFunc(a.view.Votes, RecordedVote{OptionID: vp.OptionID, Actor: cmd.Actor}, compareRecordedVoteKey)
		if dupVote {
			return "", ErrAccordEquivocation
		}
		if a.spec.Rules.BallotMode == BallotSingleChoice && vp.Position == BallotApprove {
			a.ensureApprovedActorsLocked()
			if _, dupApprove := a.approvedActors[cmd.Actor]; dupApprove {
				return "", ErrAccordEquivocation
			}
		}
		if (vp.Position == BallotApprove || vp.Position == BallotAbstain) && len(a.view.Vetoes) > 0 {
			if _, hasVeto := slices.BinarySearchFunc(a.view.Vetoes, RecordedVeto{OptionID: vp.OptionID, Actor: cmd.Actor}, compareRecordedVetoKey); hasVeto {
				return "", ErrAccordEquivocation
			}
		}
		var roles []string
		if roleIdx >= 0 && roleIdx < len(a.grantSortedRoles) {
			roles = a.grantSortedRoles[roleIdx]
		} else if len(grant.DomainRoles) > 0 {
			roles = slices.Clone(grant.DomainRoles)
			slices.Sort(roles)
		}
		recVote := RecordedVote{
			Actor:         cmd.Actor,
			GrantID:       cmd.GrantID,
			OptionID:      vp.OptionID,
			Position:      vp.Position,
			Weight:        grant.Weight,
			DomainRoles:   roles,
			RationaleHash: vp.RationaleHash,
			Height:        height,
			ReceiptHash:   receipt,
		}
		if (a.sharedSlices&accordSharedVotes) != 0 && (insertIdx < len(a.view.Votes) || len(a.view.Votes) == cap(a.view.Votes)) {
			next := make([]RecordedVote, len(a.view.Votes)+1)
			copy(next[:insertIdx], a.view.Votes[:insertIdx])
			next[insertIdx] = recVote
			copy(next[insertIdx+1:], a.view.Votes[insertIdx:])
			a.view.Votes = next
			a.sharedSlices &^= accordSharedVotes
		} else {
			a.view.Votes = append(a.view.Votes, RecordedVote{})
			copy(a.view.Votes[insertIdx+1:], a.view.Votes[insertIdx:])
			a.view.Votes[insertIdx] = recVote
		}
		if a.approvedActors != nil && vp.Position == BallotApprove {
			a.approvedActors[cmd.Actor] = struct{}{}
		}
		if len(a.voteJSONSpans) == len(a.view.Votes)-1 {
			off := uint32(len(a.voteJSONBuf))
			a.voteJSONBuf = appendRecordedVoteJSON(a.voteJSONBuf, recVote)
			span := accordByteSpan{off: off, len: uint32(len(a.voteJSONBuf)) - off}
			if (a.sharedSlices&accordSharedVoteSpans) != 0 && (insertIdx < len(a.voteJSONSpans) || len(a.voteJSONSpans) == cap(a.voteJSONSpans)) {
				nextSpans := make([]accordByteSpan, len(a.voteJSONSpans)+1)
				copy(nextSpans[:insertIdx], a.voteJSONSpans[:insertIdx])
				nextSpans[insertIdx] = span
				copy(nextSpans[insertIdx+1:], a.voteJSONSpans[insertIdx:])
				a.voteJSONSpans = nextSpans
				a.sharedSlices &^= accordSharedVoteSpans
			} else {
				a.voteJSONSpans = append(a.voteJSONSpans, accordByteSpan{})
				copy(a.voteJSONSpans[insertIdx+1:], a.voteJSONSpans[insertIdx:])
				a.voteJSONSpans[insertIdx] = span
			}
		} else {
			a.voteJSONBuf = nil
			a.voteJSONSpans = nil
			a.sharedSlices &^= accordSharedVoteSpans | accordSharedVoteBuf
		}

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
		if !validAccordID(vp.OptionID) {
			return "", fmt.Errorf("%w: VetoPayload.OptionID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec)
		}
		if !protocolHash(vp.ReasonHash) {
			return "", fmt.Errorf("%w: VetoPayload.ReasonHash must be a 64-char lowercase hex SHA-256", ErrAccordSpec)
		}
		if !uniqueStrings(vp.EvidenceIDs, maxAccordVetoEvidence, validAccordID) {
			return "", fmt.Errorf("%w: VetoPayload.EvidenceIDs must contain at most %d unique valid IDs", ErrAccordSpec, maxAccordVetoEvidence)
		}
		if !hasRecordedOption(a.view.Options, vp.OptionID) {
			return "", ErrAccordPhase
		}
		insertIdx, dupVeto := slices.BinarySearchFunc(a.view.Vetoes, RecordedVeto{OptionID: vp.OptionID, Actor: cmd.Actor}, compareRecordedVetoKey)
		if dupVeto {
			return "", ErrAccordEquivocation
		}
		if a.spec.Rules.BallotPrivacy != BallotPrivacySealedPaillier {
			if len(vp.DissentRandomness) != 0 {
				return "", fmt.Errorf("%w: VetoPayload.DissentRandomness is not allowed when BallotPrivacy is not sealed_paillier", ErrAccordSpec)
			}
			if idx, hasVote := slices.BinarySearchFunc(a.view.Votes, RecordedVote{OptionID: vp.OptionID, Actor: cmd.Actor}, compareRecordedVoteKey); hasVote {
				if pos := a.view.Votes[idx].Position; pos == BallotApprove || pos == BallotAbstain {
					return "", ErrAccordEquivocation
				}
			}
		} else {
			if err := a.verifySealedVetoConsistency(a.view, cmd.Actor, vp.OptionID, vp.DissentRandomness, deferred); err != nil {
				return "", err
			}
		}
		var priorVetoes uint32
		for _, existingVeto := range a.view.Vetoes {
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
		if len(vp.EvidenceIDs) > 0 {
			for _, evID := range vp.EvidenceIDs {
				if _, ok := slices.BinarySearchFunc(a.view.Evidence, evID, func(f VerifiedEvidenceFact, id string) int {
					return strings.Compare(f.EvidenceID, id)
				}); !ok {
					return "", ErrAccordEvidence
				}
			}
		}
		var roles []string
		if roleIdx >= 0 && roleIdx < len(a.grantSortedRoles) {
			roles = a.grantSortedRoles[roleIdx]
		} else if len(grant.DomainRoles) > 0 {
			roles = slices.Clone(grant.DomainRoles)
			slices.Sort(roles)
		}
		var evIDs []string
		if len(vp.EvidenceIDs) > 0 {
			evIDs = slices.Clone(vp.EvidenceIDs)
			slices.Sort(evIDs)
		}
		recVeto := RecordedVeto{
			Actor:       cmd.Actor,
			GrantID:     cmd.GrantID,
			OptionID:    vp.OptionID,
			DomainRoles: roles,
			ReasonHash:  vp.ReasonHash,
			EvidenceIDs: evIDs,
			Height:      height,
			ReceiptHash: receipt,
		}
		if (a.sharedSlices & accordSharedVetoes) != 0 {
			next := make([]RecordedVeto, len(a.view.Vetoes)+1)
			copy(next[:insertIdx], a.view.Vetoes[:insertIdx])
			next[insertIdx] = recVeto
			copy(next[insertIdx+1:], a.view.Vetoes[insertIdx:])
			a.view.Vetoes = next
			a.sharedSlices &^= accordSharedVetoes
		} else {
			a.view.Vetoes = append(a.view.Vetoes, RecordedVeto{})
			copy(a.view.Vetoes[insertIdx+1:], a.view.Vetoes[insertIdx:])
			a.view.Vetoes[insertIdx] = recVeto
		}
		a.vetoesJSON = nil

	case "resolve":
		if height < a.spec.VoteByHeight || height >= a.spec.ResolveByHeight {
			return "", ErrAccordPhase
		}
		if !protocolHash(cmd.Resolve.ReasonHash) {
			return "", fmt.Errorf("%w: ResolvePayload.ReasonHash must be a 64-char lowercase hex SHA-256", ErrAccordSpec)
		}
		if a.spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier {
			outcome, err := a.applySealedResolveWithWorkers(a.view, cmd, height, workers)
			if err != nil {
				return "", err
			}
			a.view.Outcome = &outcome
			a.view.Phase = outcome.Phase
			break
		}
		if cmd.Resolve.SealedTally != nil {
			return "", fmt.Errorf("%w: ResolvePayload.SealedTally is not allowed when BallotPrivacy is not sealed_paillier", ErrAccordSpec)
		}
		outcome := evaluateAccordOutcome(a.spec, a.view, cmd.Actor, height, cmd.Resolve.ReasonHash)
		a.view.Outcome = &outcome
		a.view.Phase = outcome.Phase

	case "expire":
		if height < a.spec.ResolveByHeight {
			return "", ErrAccordPhase
		}
		if !protocolHash(cmd.Expire.ReasonHash) {
			return "", fmt.Errorf("%w: ExpirePayload.ReasonHash must be a 64-char lowercase hex SHA-256", ErrAccordSpec)
		}
		outcome := evaluateExpiredOutcome(a.spec, a.view, cmd.Actor, height, cmd.Expire.ReasonHash)
		a.view.Outcome = &outcome
		a.view.Phase = AccordPhaseExpired

	default:
		return "", ErrAccordPhase
	}

	a.view.Head = receipt
	a.view.Height = height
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
	a.eventsHasher.appendEventRaw(cmdRaw, sig, receipt, a.events)
	return receipt, nil
}

func accordReceiptHash(accordID string, cmd AccordCommand, sig []byte) string {
	s := getAccordDigestScratch()
	defer putAccordDigestScratch(s)
	cmdRaw, err := appendAccordCommandJSON(s.buf[:0], cmd)
	if err != nil {
		panic(err)
	}
	s.buf = cmdRaw
	return accordReceiptHashRaw(accordID, cmdRaw, sig)
}

func (a *Accord) public(actor string) (Public, bool) {
	if a.participantsByID != nil {
		idx, ok := a.participantsByID[actor]
		if !ok {
			return Public{}, false
		}
		return a.spec.Participants[idx], true
	}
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
	g, _, err := a.authorizeWithIndex(cmd, height)
	return g, err
}

func (a *Accord) authorizeWithIndex(cmd AccordCommand, height uint64) (AccordRoleGrant, int, error) {
	perm := accordActionPermission(cmd.Action)
	if perm == "" || cmd.Scope != a.spec.Scope {
		return AccordRoleGrant{}, -1, ErrAccordAuthority
	}
	if a.rolesByID != nil {
		idx, ok := a.rolesByID[cmd.GrantID]
		if !ok {
			return AccordRoleGrant{}, -1, ErrAccordAuthority
		}
		g := a.spec.Roles[idx]
		if g.Actor != cmd.Actor || g.Scope != cmd.Scope || !hasAccordPermission(g, perm) {
			return AccordRoleGrant{}, -1, ErrAccordAuthority
		}
		if cmd.Action == "expire" {
			if height >= a.spec.ResolveByHeight && g.ExpiresAtHeight == a.spec.ResolveByHeight {
				return g, idx, nil
			}
			return AccordRoleGrant{}, -1, ErrAccordAuthority
		}
		if height < g.ExpiresAtHeight {
			return g, idx, nil
		}
		return AccordRoleGrant{}, -1, ErrAccordAuthority
	}
	for i, g := range a.spec.Roles {
		if g.ID != cmd.GrantID || g.Actor != cmd.Actor || g.Scope != cmd.Scope || !hasAccordPermission(g, perm) {
			continue
		}
		if cmd.Action == "expire" {
			if height >= a.spec.ResolveByHeight && g.ExpiresAtHeight == a.spec.ResolveByHeight {
				return g, i, nil
			}
			return AccordRoleGrant{}, -1, ErrAccordAuthority
		}
		if height < g.ExpiresAtHeight {
			return g, i, nil
		}
	}
	return AccordRoleGrant{}, -1, ErrAccordAuthority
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

func compareRecordedVoteKey(a, b RecordedVote) int {
	if c := strings.Compare(a.OptionID, b.OptionID); c != 0 {
		return c
	}
	return strings.Compare(a.Actor, b.Actor)
}

func sortRecordedVotes(votes []RecordedVote) {
	slices.SortFunc(votes, compareRecordedVoteKey)
}

func compareRecordedVetoKey(a, b RecordedVeto) int {
	if c := strings.Compare(a.OptionID, b.OptionID); c != 0 {
		return c
	}
	return strings.Compare(a.Actor, b.Actor)
}

func sortRecordedVetoes(vetoes []RecordedVeto) {
	slices.SortFunc(vetoes, compareRecordedVetoKey)
}
