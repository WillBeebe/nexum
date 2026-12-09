package nex

import (
	"crypto/ed25519"
	"slices"
	"strings"
)

const (
	accordSnapshotVersion    = 1
	AccordSnapshotHashDomain = "accord-snapshot/v1"
	AccordEventsHashDomain   = "accord-events/v1"
)

// accordSnapshot captures an authenticated incremental AccordView at
// EventCount events inside an encrypted AccordStore checkpoint. On cache miss
// or store reopen, AccordStore validates the snapshot's cryptographic bindings
// and structural invariants against Bundle.Events[:EventCount] and tail-replays
// only Bundle.Events[EventCount:], avoiding redundant re-verification of prior
// sealed CDS94 proofs while keeping AccordBundle offline verification unchanged.
type accordSnapshot struct {
	Version         int        `json:"version"`
	AccordID        string     `json:"accord_id"`
	EventCount      int        `json:"event_count"`
	Head            string     `json:"head"`
	EventsDigest    string     `json:"events_digest"`
	View            AccordView `json:"view"`
	IntegrityDigest string     `json:"integrity_digest"`
}

func accordEventsDigest(accordID string, events []AccordEvent) string {
	if len(events) == 0 {
		events = nil
	}
	return Hash(struct {
		Domain   string        `json:"domain"`
		AccordID string        `json:"accord_id"`
		Events   []AccordEvent `json:"events,omitempty"`
	}{
		Domain:   AccordEventsHashDomain,
		AccordID: accordID,
		Events:   events,
	})
}

func accordSnapshotDigest(snap accordSnapshot) string {
	return Hash(struct {
		Domain       string     `json:"domain"`
		Version      int        `json:"version"`
		AccordID     string     `json:"accord_id"`
		EventCount   int        `json:"event_count"`
		Head         string     `json:"head"`
		EventsDigest string     `json:"events_digest"`
		View         AccordView `json:"view"`
	}{
		Domain:       AccordSnapshotHashDomain,
		Version:      snap.Version,
		AccordID:     snap.AccordID,
		EventCount:   snap.EventCount,
		Head:         snap.Head,
		EventsDigest: snap.EventsDigest,
		View:         snap.View,
	})
}

func buildAccordSnapshot(a *Accord) *accordSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	events := cloneAccordEvents(a.events)
	view := cloneAccordView(a.view)
	snap := &accordSnapshot{
		Version:      accordSnapshotVersion,
		AccordID:     view.ID,
		EventCount:   len(events),
		Head:         view.Head,
		EventsDigest: accordEventsDigest(view.ID, events),
		View:         view,
	}
	snap.IntegrityDigest = accordSnapshotDigest(*snap)
	return snap
}

func cloneAccordSnapshot(snap *accordSnapshot) *accordSnapshot {
	if snap == nil {
		return nil
	}
	out := *snap
	out.View = cloneAccordView(snap.View)
	return &out
}

func validAccordSnapshotStrings(snap accordSnapshot) bool {
	if !validUTF8NoControl(snap.AccordID) || !validUTF8NoControl(snap.Head) ||
		!validUTF8NoControl(snap.EventsDigest) || !validUTF8NoControl(snap.IntegrityDigest) {
		return false
	}
	return validAccordViewStrings(snap.View)
}

func validAccordViewStrings(v AccordView) bool {
	if !validUTF8NoControl(v.ID) || !validUTF8NoControl(v.Head) || !validUTF8NoControl(string(v.Phase)) {
		return false
	}
	for _, ro := range v.Options {
		if !validAccordOptionStrings(ro.Option) || !validUTF8NoControl(ro.ProposedBy) {
			return false
		}
	}
	for _, f := range v.Evidence {
		if !validVerifiedEvidenceFactStrings(f) {
			return false
		}
	}
	for _, vote := range v.Votes {
		if !validRecordedVoteStrings(vote) {
			return false
		}
	}
	for _, sb := range v.SealedBallots {
		if !validUTF8NoControl(sb.Actor) || !validUTF8NoControl(sb.GrantID) ||
			!validUTF8NoControl(sb.RationaleHash) || !validUTF8NoControl(sb.ReceiptHash) {
			return false
		}
		for _, dr := range sb.DomainRoles {
			if !validUTF8NoControl(dr) {
				return false
			}
		}
		for _, opt := range sb.Options {
			if !validUTF8NoControl(opt.OptionID) {
				return false
			}
		}
	}
	for _, vt := range v.Vetoes {
		if !validRecordedVetoStrings(vt) {
			return false
		}
	}
	if v.Outcome != nil && !validAccordOutcomeStrings(*v.Outcome) {
		return false
	}
	return true
}

func validVerifiedEvidenceFactStrings(f VerifiedEvidenceFact) bool {
	if !validUTF8NoControl(f.EvidenceID) || !validUTF8NoControl(string(f.Kind)) ||
		!validUTF8NoControl(string(f.Assurance)) || !validUTF8NoControl(f.ProofHash) ||
		!validUTF8NoControl(f.GoalID) || !validUTF8NoControl(f.TaskID) ||
		!validUTF8NoControl(f.AuthorityID) || !validUTF8NoControl(f.WorkerID) ||
		!validUTF8NoControl(f.ProtocolID) || !validUTF8NoControl(f.ProtocolHead) ||
		!validUTF8NoControl(f.ResultHash) || !validUTF8NoControl(string(f.Outcome)) ||
		!validUTF8NoControl(f.ProtocolPhase) || !validUTF8NoControl(string(f.WorkOutcome)) ||
		!validUTF8NoControl(f.ResolutionOutcome) || !validUTF8NoControl(f.Disposition) ||
		!validUTF8NoControl(f.AttestedBy) {
		return false
	}
	for _, s := range f.DissentingWitnesses {
		if !validUTF8NoNUL(s) {
			return false
		}
	}
	for _, s := range f.ReviewingWitnesses {
		if !validUTF8NoNUL(s) {
			return false
		}
	}
	for _, s := range f.MissingWitnesses {
		if !validUTF8NoNUL(s) {
			return false
		}
	}
	for _, s := range f.Participants {
		if !validUTF8NoNUL(s) {
			return false
		}
	}
	for _, art := range f.Artifacts {
		if !validUTF8NoNUL(art.Slot) || !validUTF8NoNUL(art.Digest) {
			return false
		}
	}
	for _, s := range f.SuccessorSpecs {
		if !validUTF8NoControl(s) || !protocolHash(s) {
			return false
		}
	}
	return validNamedArtifactsStrings(f.ArtifactRefs)
}

func validRecordedVoteStrings(v RecordedVote) bool {
	if !validUTF8NoControl(v.Actor) || !validUTF8NoControl(v.GrantID) ||
		!validUTF8NoControl(v.OptionID) || !validUTF8NoControl(string(v.Position)) ||
		!validUTF8NoControl(v.RationaleHash) || !validUTF8NoControl(v.ReceiptHash) {
		return false
	}
	for _, dr := range v.DomainRoles {
		if !validUTF8NoControl(dr) {
			return false
		}
	}
	return true
}

func validRecordedVetoStrings(v RecordedVeto) bool {
	if !validUTF8NoControl(v.Actor) || !validUTF8NoControl(v.GrantID) ||
		!validUTF8NoControl(v.OptionID) || !validUTF8NoControl(v.ReasonHash) ||
		!validUTF8NoControl(v.ReceiptHash) {
		return false
	}
	for _, dr := range v.DomainRoles {
		if !validUTF8NoControl(dr) {
			return false
		}
	}
	for _, ev := range v.EvidenceIDs {
		if !validUTF8NoControl(ev) {
			return false
		}
	}
	return true
}

func validAccordOutcomeStrings(o AccordOutcome) bool {
	if !validUTF8NoControl(string(o.Phase)) || !validUTF8NoControl(o.WinningOptionID) ||
		!validUTF8NoControl(o.WinningCommitment) || !validUTF8NoControl(string(o.DeadlockReason)) ||
		!validUTF8NoControl(o.ExpiredReasonHash) || !validUTF8NoControl(o.ResolvedBy) ||
		!validUTF8NoControl(o.ReasonHash) {
		return false
	}
	if o.WinningBinding != nil && !validOptionBindingStrings(*o.WinningBinding) {
		return false
	}
	for _, t := range o.Tallies {
		if !validUTF8NoControl(t.OptionID) {
			return false
		}
		for _, list := range [][]string{
			t.SatisfiedEvidenceIDs, t.Approvers, t.Dissenters, t.Abstainers,
			t.MissingRoles, t.Vetoers, t.DisqualificationReasons,
		} {
			for _, s := range list {
				if !validUTF8NoControl(s) {
					return false
				}
			}
		}
		for _, fp := range t.FailedPredicates {
			if !validUTF8NoControl(fp.EvidenceID) || !validUTF8NoControl(string(fp.Op)) || !validUTF8NoControl(fp.Reason) {
				return false
			}
		}
	}
	for _, v := range o.WinningOptionDissents {
		if !validRecordedVoteStrings(v) {
			return false
		}
	}
	for _, vt := range o.WinningOptionVetoes {
		if !validRecordedVetoStrings(vt) {
			return false
		}
	}
	for _, f := range o.EvidenceSummary {
		if !validVerifiedEvidenceFactStrings(f) {
			return false
		}
	}
	for _, id := range o.TiedOptionIDs {
		if !validUTF8NoControl(id) {
			return false
		}
	}
	return true
}

// restoreAccordFromSnapshot validates snap against bundle.Spec and
// bundle.Events[:snap.EventCount] without re-verifying historical sealed CDS94
// or GMR proofs, restores the Accord state at snap.EventCount, and replays any
// trailing events bundle.Events[snap.EventCount:] through full cryptographic
// verification. Returns the restored Accord and the number of tail events replayed.
func restoreAccordFromSnapshot(bundle AccordBundle, snap *accordSnapshot, expectedAccordID, expectedHead string, workers int) (*Accord, int, error) {
	if snap == nil {
		return nil, 0, ErrCorruptStore
	}
	if !protocolHash(expectedAccordID) || !protocolHash(expectedHead) {
		return nil, 0, ErrAccordStale
	}
	if !validAccordBundleStrings(bundle) || !validAccordSnapshotStrings(*snap) {
		return nil, 0, ErrAccordSpec
	}

	a, err := NewAccord(bundle.Spec)
	if err != nil {
		return nil, 0, err
	}
	if a.view.ID != expectedAccordID || len(bundle.Events) > int(bundle.Spec.MaxEvents) {
		return nil, 0, ErrAccordStale
	}

	if snap.Version != accordSnapshotVersion ||
		snap.AccordID != expectedAccordID ||
		snap.EventCount < 0 || snap.EventCount > len(bundle.Events) ||
		!protocolHash(snap.Head) || !protocolHash(snap.EventsDigest) || !protocolHash(snap.IntegrityDigest) {
		return nil, 0, ErrCorruptStore
	}

	view := cloneAccordView(snap.View)
	if view.ID != expectedAccordID || view.Head != snap.Head ||
		view.AllowProposals != a.spec.AllowProposals ||
		view.ProposalByHeight != a.spec.ProposalByHeight ||
		view.VoteByHeight != a.spec.VoteByHeight ||
		view.ResolveByHeight != a.spec.ResolveByHeight {
		return nil, 0, ErrCorruptStore
	}

	if accordSnapshotDigest(*snap) != snap.IntegrityDigest {
		return nil, 0, ErrCorruptStore
	}

	prefix := bundle.Events[:snap.EventCount]
	if accordEventsDigest(expectedAccordID, prefix) != snap.EventsDigest {
		return nil, 0, ErrCorruptStore
	}

	if err := validateSnapshotViewAgainstPrefix(a, prefix, view); err != nil {
		return nil, 0, err
	}

	a.restoreSnapshotState(cloneAccordEvents(prefix), view)

	tail := bundle.Events[snap.EventCount:]
	if len(tail) == 0 {
		if a.view.Head != expectedHead {
			return nil, 0, ErrAccordStale
		}
		return a, 0, nil
	}

	if a.spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier && len(tail) > 1 && workers != 1 {
		restored, err := replaySealedAccordEvents(a, tail, expectedHead, workers)
		if err != nil {
			return nil, 0, err
		}
		return restored, len(tail), nil
	}

	for _, e := range tail {
		before := len(a.events)
		head, err := a.applyWithOptions(e.Command, e.Signature, e.Command.Height, workers, nil)
		if err != nil {
			return nil, 0, err
		}
		if head != e.ReceiptHash || len(a.events) != before+1 {
			return nil, 0, ErrAccordStale
		}
	}
	if a.view.Head != expectedHead {
		return nil, 0, ErrAccordStale
	}
	return a, len(tail), nil
}

// validateSnapshotViewAgainstPrefix performs O(N) structural, hash-chain,
// authorization, and deterministic projection checks binding snap.View to
// bundle.Events[:EventCount] without executing expensive CDS94/GMR/Ed25519
// verification on already-persisted prefix events.
func validateSnapshotViewAgainstPrefix(a *Accord, prefix []AccordEvent, view AccordView) error {
	sealed := a.spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier

	var expectedOpts []RecordedOption
	if len(a.view.Options) > 0 {
		expectedOpts = make([]RecordedOption, len(a.view.Options))
		for i, ro := range a.view.Options {
			expectedOpts[i] = RecordedOption{Option: cloneAccordOption(ro.Option)}
		}
	}
	optionSet := make(map[string]bool, len(expectedOpts))
	for _, ro := range expectedOpts {
		optionSet[ro.Option.ID] = true
	}

	type expectedAttest struct {
		evidenceID string
		kind       EvidenceKind
		actor      string
		height     uint64
	}
	var expectedAttests []expectedAttest
	attestedSet := make(map[string]bool)

	var expectedVotes []RecordedVote
	var expectedSealed []RecordedSealedBallot
	var expectedVetoes []RecordedVeto

	seenReq := make(map[string]bool, len(prefix))
	prevHead := a.view.ID
	var prevHeight uint64
	var resolvedEvent *AccordEvent
	var expiredEvent *AccordEvent
	terminal := false

	for i := range prefix {
		e := &prefix[i]
		cmd := e.Command
		if !accordCommandShape(cmd) || cmd.AccordID != a.view.ID || cmd.Head != prevHead ||
			cmd.Height == 0 || cmd.Height < prevHeight ||
			len(e.Signature) != ed25519.SignatureSize || !protocolHash(e.ReceiptHash) {
			return ErrCorruptStore
		}
		if terminal {
			return ErrCorruptStore
		}
		if _, ok := a.public(cmd.Actor); !ok {
			return ErrCorruptStore
		}
		reqKey := cmd.Actor + "\x00" + cmd.RequestID
		if seenReq[reqKey] {
			return ErrCorruptStore
		}
		seenReq[reqKey] = true

		grant, err := a.authorize(cmd, cmd.Height)
		if err != nil {
			return ErrCorruptStore
		}

		switch cmd.Action {
		case "propose":
			if !a.spec.AllowProposals || cmd.Height >= a.spec.ProposalByHeight || len(expectedOpts) >= maxAccordOptions {
				return ErrCorruptStore
			}
			opt := cmd.Propose.Option
			if optionSet[opt.ID] || validateAccordOption(opt, a.evidenceByID, a.roleVoterCount, a.roleVoterWeight) != nil {
				return ErrCorruptStore
			}
			optionSet[opt.ID] = true
			expectedOpts = append(expectedOpts, RecordedOption{
				Option:           cloneAccordOption(opt),
				ProposedBy:       cmd.Actor,
				ProposedAtHeight: cmd.Height,
			})
			sortRecordedOptions(expectedOpts)

		case "attest":
			if cmd.Height >= a.spec.VoteByHeight {
				return ErrCorruptStore
			}
			slot, exists := a.evidenceByID[cmd.Attest.EvidenceID]
			if !exists || attestedSet[slot.ID] {
				return ErrCorruptStore
			}
			if slot.RequiredAttester != "" && cmd.Actor != slot.RequiredAttester {
				return ErrCorruptStore
			}
			attestedSet[slot.ID] = true
			expectedAttests = append(expectedAttests, expectedAttest{
				evidenceID: slot.ID,
				kind:       slot.Kind,
				actor:      cmd.Actor,
				height:     cmd.Height,
			})

		case "vote":
			if cmd.Height < a.spec.ProposalByHeight || cmd.Height >= a.spec.VoteByHeight {
				return ErrCorruptStore
			}
			var roles []string
			if len(grant.DomainRoles) > 0 {
				roles = slices.Clone(grant.DomainRoles)
				slices.Sort(roles)
			}
			if sealed {
				vp := cmd.Vote
				if vp.Sealed == nil || vp.OptionID != "" || vp.Position != "" || !protocolHash(vp.Sealed.RationaleHash) ||
					len(vp.Sealed.Options) != len(expectedOpts) {
					return ErrCorruptStore
				}
				recOpts := make([]RecordedSealedOption, len(vp.Sealed.Options))
				for j, ob := range vp.Sealed.Options {
					if ob.OptionID != expectedOpts[j].Option.ID || len(ob.ApproveCT) == 0 || len(ob.DissentCT) == 0 {
						return ErrCorruptStore
					}
					recOpts[j] = RecordedSealedOption{
						OptionID:  ob.OptionID,
						ApproveCT: slices.Clone(ob.ApproveCT),
						DissentCT: slices.Clone(ob.DissentCT),
					}
				}
				expectedSealed = append(expectedSealed, RecordedSealedBallot{
					Actor:         cmd.Actor,
					GrantID:       cmd.GrantID,
					Weight:        grant.Weight,
					DomainRoles:   roles,
					Options:       recOpts,
					RationaleHash: vp.Sealed.RationaleHash,
					Height:        cmd.Height,
					ReceiptHash:   e.ReceiptHash,
				})
			} else {
				vp := cmd.Vote
				if vp.Sealed != nil || !validAccordID(vp.OptionID) || !allowedBallotPosition(vp.Position) ||
					!protocolHash(vp.RationaleHash) || !optionSet[vp.OptionID] {
					return ErrCorruptStore
				}
				expectedVotes = append(expectedVotes, RecordedVote{
					Actor:         cmd.Actor,
					GrantID:       cmd.GrantID,
					OptionID:      vp.OptionID,
					Position:      vp.Position,
					Weight:        grant.Weight,
					DomainRoles:   roles,
					RationaleHash: vp.RationaleHash,
					Height:        cmd.Height,
					ReceiptHash:   e.ReceiptHash,
				})
			}

		case "veto":
			if cmd.Height < a.spec.ProposalByHeight || cmd.Height >= a.spec.VoteByHeight ||
				a.spec.Rules.Veto.Mode == VetoDisabled {
				return ErrCorruptStore
			}
			if len(a.spec.Rules.Veto.AllowedDomainRoles) > 0 && !slicesIntersect(grant.DomainRoles, a.spec.Rules.Veto.AllowedDomainRoles) {
				return ErrCorruptStore
			}
			vp := cmd.Veto
			if !validAccordID(vp.OptionID) || !protocolHash(vp.ReasonHash) || !optionSet[vp.OptionID] ||
				!uniqueStrings(vp.EvidenceIDs, maxAccordVetoEvidence, validAccordID) {
				return ErrCorruptStore
			}
			if a.spec.Rules.Veto.RequireEvidence && len(vp.EvidenceIDs) == 0 {
				return ErrCorruptStore
			}
			for _, evID := range vp.EvidenceIDs {
				if !attestedSet[evID] {
					return ErrCorruptStore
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
			expectedVetoes = append(expectedVetoes, RecordedVeto{
				Actor:       cmd.Actor,
				GrantID:     cmd.GrantID,
				OptionID:    vp.OptionID,
				DomainRoles: roles,
				ReasonHash:  vp.ReasonHash,
				EvidenceIDs: evIDs,
				Height:      cmd.Height,
				ReceiptHash: e.ReceiptHash,
			})

		case "resolve":
			if cmd.Height < a.spec.VoteByHeight || cmd.Height >= a.spec.ResolveByHeight || !protocolHash(cmd.Resolve.ReasonHash) {
				return ErrCorruptStore
			}
			resolvedEvent = e
			terminal = true

		case "expire":
			if cmd.Height < a.spec.ResolveByHeight || !protocolHash(cmd.Expire.ReasonHash) {
				return ErrCorruptStore
			}
			expiredEvent = e
			terminal = true

		default:
			return ErrCorruptStore
		}

		prevHead = e.ReceiptHash
		prevHeight = cmd.Height
	}

	if view.Head != prevHead || view.Height != prevHeight {
		return ErrCorruptStore
	}

	// Verify Options projection matches genesis + proposed options exactly.
	if len(view.Options) != len(expectedOpts) || Hash(view.Options) != Hash(expectedOpts) {
		return ErrCorruptStore
	}

	// Verify Evidence projection matches attested slots (sorted by EvidenceID).
	slices.SortFunc(expectedAttests, func(x, y expectedAttest) int {
		return strings.Compare(x.evidenceID, y.evidenceID)
	})
	if len(view.Evidence) != len(expectedAttests) {
		return ErrCorruptStore
	}
	for i, exp := range expectedAttests {
		got := view.Evidence[i]
		if got.EvidenceID != exp.evidenceID || got.Kind != exp.kind ||
			got.Assurance != EvidenceFactsVerified || !protocolHash(got.ProofHash) ||
			got.AttestedBy != exp.actor || got.AttestedAtHeight != exp.height {
			return ErrCorruptStore
		}
	}

	// Verify Votes / SealedBallots projections match prefix events exactly.
	if sealed {
		if len(view.Votes) != 0 {
			return ErrCorruptStore
		}
		sortRecordedSealedBallots(expectedSealed)
		for i := 1; i < len(expectedSealed); i++ {
			if expectedSealed[i].Actor == expectedSealed[i-1].Actor {
				return ErrCorruptStore
			}
		}
		if len(view.SealedBallots) != len(expectedSealed) || Hash(view.SealedBallots) != Hash(expectedSealed) {
			return ErrCorruptStore
		}
	} else {
		if len(view.SealedBallots) != 0 {
			return ErrCorruptStore
		}
		sortRecordedVotes(expectedVotes)
		for i := 1; i < len(expectedVotes); i++ {
			if expectedVotes[i].OptionID == expectedVotes[i-1].OptionID && expectedVotes[i].Actor == expectedVotes[i-1].Actor {
				return ErrCorruptStore
			}
		}
		if len(view.Votes) != len(expectedVotes) || Hash(view.Votes) != Hash(expectedVotes) {
			return ErrCorruptStore
		}
	}

	// Verify Vetoes projection matches prefix events exactly.
	sortRecordedVetoes(expectedVetoes)
	for i := 1; i < len(expectedVetoes); i++ {
		if expectedVetoes[i].OptionID == expectedVetoes[i-1].OptionID && expectedVetoes[i].Actor == expectedVetoes[i-1].Actor {
			return ErrCorruptStore
		}
	}
	if len(view.Vetoes) != len(expectedVetoes) || Hash(view.Vetoes) != Hash(expectedVetoes) {
		return ErrCorruptStore
	}

	// Verify Phase and deterministic Outcome projection.
	switch {
	case resolvedEvent == nil && expiredEvent == nil:
		if view.Phase != AccordPhaseOpen || view.Outcome != nil {
			return ErrCorruptStore
		}
	case expiredEvent != nil:
		if view.Phase != AccordPhaseExpired || view.Outcome == nil {
			return ErrCorruptStore
		}
		expOut := evaluateExpiredOutcome(a.spec, view, expiredEvent.Command.Actor, expiredEvent.Command.Height, expiredEvent.Command.Expire.ReasonHash)
		if view.Outcome.Hash() != expOut.Hash() {
			return ErrCorruptStore
		}
	case resolvedEvent != nil:
		if view.Outcome == nil || (view.Phase != AccordPhaseDecided && view.Phase != AccordPhaseDeadlocked) || view.Outcome.Phase != view.Phase {
			return ErrCorruptStore
		}
		if !sealed {
			if resolvedEvent.Command.Resolve.SealedTally != nil {
				return ErrCorruptStore
			}
			expOut := evaluateAccordOutcome(a.spec, view, resolvedEvent.Command.Actor, resolvedEvent.Command.Height, resolvedEvent.Command.Resolve.ReasonHash)
			if view.Outcome.Phase != expOut.Phase || view.Outcome.Hash() != expOut.Hash() {
				return ErrCorruptStore
			}
		} else {
			expOut, err := evaluateSealedOutcomeForSnapshot(a.spec, view, resolvedEvent.Command)
			if err != nil || view.Outcome.Phase != expOut.Phase || view.Outcome.Hash() != expOut.Hash() {
				return ErrCorruptStore
			}
		}
	}
	return nil
}

// evaluateSealedOutcomeForSnapshot deterministically recomputes the sealed
// AccordOutcome from the already-persisted SealedTally counts/weights and
// view's Evidence/Vetoes without repeating Paillier GMR proof verification.
func evaluateSealedOutcomeForSnapshot(spec AccordSpec, view AccordView, cmd AccordCommand) (AccordOutcome, error) {
	if spec.SealedTally == nil || cmd.Actor != spec.SealedTally.TallyAuthority {
		return AccordOutcome{}, ErrCorruptStore
	}
	st := cmd.Resolve.SealedTally
	if st == nil || len(st.Options) != len(view.Options) {
		return AccordOutcome{}, ErrCorruptStore
	}

	partCount, partWeight := computeSealedParticipation(view.SealedBallots)
	facts := factsMapFromSlice(view.Evidence)
	vetoesByOption := make(map[string][]RecordedVeto, len(view.Options))
	for _, vt := range view.Vetoes {
		vetoesByOption[vt.OptionID] = append(vetoesByOption[vt.OptionID], vt)
	}

	tallies := make([]OptionTally, len(view.Options))
	passedWithoutVeto := make(map[string]bool, len(view.Options))

	for i, ro := range view.Options {
		opt := ro.Option
		optProof := st.Options[i]
		if optProof.OptionID != opt.ID {
			return AccordOutcome{}, ErrCorruptStore
		}
		if optProof.ApproveCount > partCount || optProof.DissentCount > partCount ||
			optProof.ApproveCount > partCount-optProof.DissentCount ||
			optProof.ApproveWeight > partWeight || optProof.DissentWeight > partWeight ||
			optProof.ApproveWeight > partWeight-optProof.DissentWeight {
			return AccordOutcome{}, ErrCorruptStore
		}
		reqs := mergeMandatoryRoles(spec.Rules.MandatoryRoles, opt.ExtraMandatoryRoles)
		if len(optProof.RoleTallies) != len(reqs) {
			return AccordOutcome{}, ErrCorruptStore
		}
		var missingRoles []string
		for j, req := range reqs {
			rt := optProof.RoleTallies[j]
			if rt.Role != req.Role || rt.ApproveCount > optProof.ApproveCount || rt.ApproveWeight > optProof.ApproveWeight {
				return AccordOutcome{}, ErrCorruptStore
			}
			if rt.ApproveCount < req.MinApprovals || rt.ApproveWeight < req.MinWeight {
				missingRoles = append(missingRoles, req.Role)
			}
		}
		slices.Sort(missingRoles)

		gs := evaluateOptionGuard(opt, facts)
		tally := OptionTally{
			OptionID:             opt.ID,
			Priority:             opt.Priority,
			GuardPassed:          gs.Passed,
			SatisfiedEvidenceIDs: gs.SatisfiedEvidenceIDs,
			FailedPredicates:     gs.FailedPredicates,
			ApproveCount:         optProof.ApproveCount,
			ApproveWeight:        optProof.ApproveWeight,
			DissentCount:         optProof.DissentCount,
			DissentWeight:        optProof.DissentWeight,
			MissingRoles:         missingRoles,
		}
		finalized, nonVetoOK := finalizeOptionTally(tally, vetoesByOption[opt.ID], spec.Rules)
		passedWithoutVeto[opt.ID] = nonVetoOK
		tallies[i] = finalized
	}

	return evaluateAccordOutcomeFromTallies(spec, view, partCount, partWeight, tallies, passedWithoutVeto, cmd.Actor, cmd.Height, cmd.Resolve.ReasonHash), nil
}
