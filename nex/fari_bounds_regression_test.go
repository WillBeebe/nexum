package nex

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSteeringBoundsAndUnboundedProfile(t *testing.T) {
	issuer := v3NewActor(t)
	payloadHash := Hash("steer-payload-v3")

	// 1. >64 selector values (up to maxSteerSelectorValues = 1024) must validate, sign, verify, and match.
	roles1024 := make([]string, 1024)
	shards1024 := make([]int, 1024)
	tags1024 := make([]string, 1024)
	for i := range 1024 {
		roles1024[i] = fmt.Sprintf("role-%04d", i)
		shards1024[i] = i
		tags1024[i] = fmt.Sprintf("tag-%04d", i)
	}
	sel1024 := SteerSelector{
		Roles:  roles1024,
		Shards: shards1024,
		Tags:   tags1024,
	}
	if !sel1024.valid() {
		t.Fatal("1024-value SteerSelector should be valid")
	}

	// 1025 values must be rejected.
	badSel := SteerSelector{Roles: append(append([]string{}, roles1024...), "role-1024")}
	if badSel.valid() {
		t.Fatal("1025-value SteerSelector should be invalid")
	}

	// Layer 0 with >1024 selector must still return ErrConstitutionalLock.
	if _, err := SignSteerDirective(issuer.id, SteerDirective{
		DirectiveID:   "d-l0",
		Layer:         0,
		Op:            SteerAppend,
		Selector:      badSel,
		PayloadSHA256: payloadHash,
	}); !errors.Is(err, ErrConstitutionalLock) {
		t.Fatalf("Layer 0 err = %v, want ErrConstitutionalLock", err)
	}

	// Sign and verify directive with 1024 shards against authority with 1100 AllowedShards (>64 and >1024).
	allowed1100 := make([]int, 1100)
	for i := range allowed1100 {
		allowed1100[i] = i
	}
	dir1024 := SteerDirective{
		DirectiveID:   "dir-1024",
		Epoch:         1,
		Layer:         2,
		Op:            SteerAppend,
		Selector:      sel1024,
		Priority:      10,
		PayloadSHA256: payloadHash,
	}
	signed1024, err := SignSteerDirective(issuer.id, dir1024)
	if err != nil {
		t.Fatalf("SignSteerDirective(1024 selector): %v", err)
	}
	auth1100 := SteerAuthority{Key: issuer.pub, AllowedShards: allowed1100, MaxLayer: 3}
	if err := VerifySteerDirective(signed1024, []SteerAuthority{auth1100}, 1, nil); err != nil {
		t.Fatalf("VerifySteerDirective(1100 AllowedShards): %v", err)
	}

	// 2. AgentProfile with >64 and >1024 tags AND >256 / >4096-byte AgentID must match cleanly.
	profTags := make([]string, 1150)
	for i := range profTags {
		profTags[i] = fmt.Sprintf("ptag-%04d", i)
	}
	profTags[1149] = "tag-1023"
	bigProfile := AgentProfile{
		AgentID: strings.Repeat("a", 5000),
		Role:    "builder",
		Shard:   1023,
		Tags:    profTags,
	}
	if !(SteerSelector{Roles: []string{"builder"}}).Matches(bigProfile) {
		t.Fatal("selector matching Roles=[builder] failed on 1150-tag / 5000-byte AgentID profile")
	}
	if !(SteerSelector{Tags: []string{"tag-1023"}}).Matches(bigProfile) {
		t.Fatal("selector matching tail tag beyond index 1024 failed")
	}
	if !sel1024.Matches(AgentProfile{Role: "role-1023", Shard: 1023, Tags: profTags}) {
		t.Fatal("1024-value selector failed to match 1150-tag profile")
	}

	// 3. ComposeContextStack with >256 directives (300 directives) and >4096 directives (4200 directives)
	// plus an oversized profile must never silently drop entries.
	l0 := Hash("l0-constitution")
	dirs300 := make([]SteerDirective, 300)
	for i := range dirs300 {
		dirs300[i] = SteerDirective{
			DirectiveID:   fmt.Sprintf("d-%04d", i),
			Epoch:         1,
			Layer:         2,
			Op:            SteerAppend,
			Selector:      SteerSelector{Roles: []string{"builder"}},
			Priority:      i,
			PayloadSHA256: payloadHash,
			Issuer:        issuer.pub.ID(),
		}
	}
	layers300, hash300 := ComposeContextStack(l0, dirs300, bigProfile)
	if len(layers300) != 300 {
		t.Fatalf("ComposeContextStack(300 directives): got %d layers, want 300", len(layers300))
	}
	if layers300[0].DirectiveID != "d-0299" || layers300[299].DirectiveID != "d-0000" {
		t.Fatalf("ComposeContextStack(300) unexpected order: first=%s last=%s", layers300[0].DirectiveID, layers300[299].DirectiveID)
	}
	if !protocolHash(hash300) {
		t.Fatalf("ComposeContextStack(300) invalid hash %q", hash300)
	}

	// 4200 distinct directives across layers (including a revoke and a replace winner).
	dirs4200 := make([]SteerDirective, 0, 4202)
	for i := range 4200 {
		dirs4200 = append(dirs4200, SteerDirective{
			DirectiveID:   fmt.Sprintf("big-%05d", i),
			Epoch:         1,
			Layer:         3,
			Op:            SteerAppend,
			Selector:      SteerSelector{Roles: []string{"builder"}},
			Priority:      10,
			PayloadSHA256: payloadHash,
			Issuer:        issuer.pub.ID(),
		})
	}
	// Revoke big-00000 at epoch 2.
	dirs4200 = append(dirs4200, SteerDirective{
		DirectiveID: "big-00000",
		Epoch:       2,
		Layer:       3,
		Op:          SteerRevoke,
		Selector:    SteerSelector{Roles: []string{"builder"}},
		Issuer:      issuer.pub.ID(),
	})
	// Add a layer-4 replace winner that drops lower-priority layer-4 append.
	dirs4200 = append(dirs4200,
		SteerDirective{DirectiveID: "l4-low", Epoch: 1, Layer: 4, Op: SteerAppend, Selector: SteerSelector{Roles: []string{"builder"}}, Priority: 1, PayloadSHA256: payloadHash, Issuer: issuer.pub.ID()},
		SteerDirective{DirectiveID: "l4-win", Epoch: 1, Layer: 4, Op: SteerReplace, Selector: SteerSelector{Roles: []string{"builder"}}, Priority: 5, PayloadSHA256: payloadHash, Issuer: issuer.pub.ID()},
	)
	layers4200, _ := ComposeContextStack(l0, dirs4200, bigProfile)
	// Expected: 4199 layer-3 appends + 1 layer-4 replace winner = 4200 layers.
	if len(layers4200) != 4200 {
		t.Fatalf("ComposeContextStack(4200+ directives): got %d layers, want 4200", len(layers4200))
	}
	if layers4200[len(layers4200)-1].DirectiveID != "l4-win" {
		t.Fatalf("expected l4-win as final layer, got %+v", layers4200[len(layers4200)-1])
	}
}

func TestVerifyAssignmentTransitionHistoryOver256(t *testing.T) {
	authority := v3NewActor(t)
	worker := v3NewActor(t)
	reviewers := make([]v3TestActor, 10)
	eligible := make([]ReviewEligiblePrincipal, len(reviewers))
	for i := range reviewers {
		reviewers[i] = v3NewActor(t)
		eligible[i] = ReviewEligiblePrincipal{
			Principal:   reviewers[i].pub,
			ModelFamily: fmt.Sprintf("fam-%d", i%3),
		}
	}

	const numSlots = 5
	const epochsPerSlot = 64 // 5 * 64 = 320 transitions (> 256)
	slots := make([]ReviewSlotSpec, numSlots)
	for s := range numSlots {
		slots[s] = ReviewSlotSpec{SlotID: fmt.Sprintf("slot-%d", s)}
	}
	evRef := ArtifactRef{
		Digest:    Hash("evidence-blob"),
		Size:      128,
		MediaType: "application/json",
	}
	subject, err := SignReviewSubject(authority.id, ReviewSubject{
		TaskID:               Hash("task-320-transitions"),
		WorkGeneration:       1,
		ProtocolID:           "proto-slots-320",
		SpecDigest:           Hash("spec-320"),
		StageID:              "review",
		SelectedReportDigest: Hash("report-320"),
		ReviewInputManifest: EvidenceManifest{
			Outputs:    []NamedArtifact{{Name: "output", Ref: evRef}},
			MethodHash: Hash("method-320"),
		},
		WorkerID:           worker.pub.ID(),
		Quorum:             WitnessQuorum{RequiredM: 3, TotalN: numSlots},
		ReviewPolicy:       GradedReviewPolicy{MaxAllowedMajor: 1, BlockOnCritical: true},
		Slots:              slots,
		EligiblePrincipals: eligible,
		MaxSlotEpoch:       epochsPerSlot,
	})
	if err != nil {
		t.Fatalf("SignReviewSubject: %v", err)
	}
	subjectDigest, err := subject.Digest()
	if err != nil {
		t.Fatalf("subject.Digest: %v", err)
	}

	transitions := make([]AssignmentTransition, 0, numSlots*epochsPerSlot)
	for s := range numSlots {
		pA := reviewers[2*s].pub.ID()
		pB := reviewers[2*s+1].pub.ID()
		var prev AssignmentTransition
		var prevDigest string
		for ep := uint64(1); ep <= epochsPerSlot; ep++ {
			curPrincipal := pA
			if ep%2 == 0 {
				curPrincipal = pB
			}
			tr := AssignmentTransition{
				SubjectDigest: subjectDigest,
				SlotID:        slots[s].SlotID,
				NextEpoch:     ep,
				PrincipalID:   curPrincipal,
				ReasonCode:    TransitionReasonInitialAssignment,
				Reason:        fmt.Sprintf("assign slot %d epoch %d", s, ep),
			}
			if ep > 1 {
				tr.PriorAssignmentDigest = prevDigest
				tr.PriorEpoch = prev.NextEpoch
				tr.PriorPrincipalID = prev.PrincipalID
				tr.ReasonCode = TransitionReasonExplicitRelease
				tr.EvidenceRef = &evRef
			}
			signed, err := SignAssignmentTransition(authority.id, tr)
			if err != nil {
				t.Fatalf("SignAssignmentTransition(slot=%d ep=%d): %v", s, ep, err)
			}
			prev = signed
			prevDigest, err = signed.Digest()
			if err != nil {
				t.Fatalf("signed.Digest: %v", err)
			}
			transitions = append(transitions, signed)
		}
	}
	if len(transitions) != 320 {
		t.Fatalf("built %d transitions, want 320", len(transitions))
	}

	bySlot, selected, err := VerifyAssignmentTransitionHistory(authority.pub, subject, transitions)
	if err != nil {
		t.Fatalf("VerifyAssignmentTransitionHistory(320 transitions): %v", err)
	}
	if len(bySlot) != numSlots || len(selected) != numSlots {
		t.Fatalf("got bySlot=%d selected=%d, want %d", len(bySlot), len(selected), numSlots)
	}
	for s := range numSlots {
		sid := slots[s].SlotID
		if len(bySlot[sid]) != epochsPerSlot || selected[sid].NextEpoch != epochsPerSlot {
			t.Fatalf("slot %s: len=%d selectedEpoch=%d, want %d", sid, len(bySlot[sid]), selected[sid].NextEpoch, epochsPerSlot)
		}
	}
}

func TestProtocolSpecV3Over256OutgoingTransitionsFromSingleStage(t *testing.T) {
	// 1 entry stage s0 + 65 downstream stages s1..s65, with 4 distinct conditions each = 260 outgoing edges from s0.
	stages := make([]StageSpec, 0, 66)
	stages = append(stages, StageSpec{ID: "s00", Kind: StageKindWork, Entry: true})
	for i := 1; i <= 65; i++ {
		stages = append(stages, StageSpec{ID: fmt.Sprintf("s%02d", i), Kind: StageKindTerminal, Terminal: true})
	}
	conds := []TransitionCondition{
		TransitionAlways,
		TransitionOnAccepted,
		TransitionOnRejected,
		TransitionOnWinnerCommit,
	}
	transitions := make([]TransitionRule, 0, 260)
	for i := 1; i <= 65; i++ {
		to := fmt.Sprintf("s%02d", i)
		for _, c := range conds {
			transitions = append(transitions, TransitionRule{
				From:      "s00",
				To:        to,
				Condition: c,
			})
		}
	}
	spec := ProtocolSpecV3{
		Version:     ProtocolVersionV3,
		ProtocolID:  "proto-fanout-260",
		Stages:      stages,
		Transitions: transitions,
	}
	if err := spec.Validate(); err != nil {
		t.Fatalf("ProtocolSpecV3.Validate(260 outgoing edges from s00): %v", err)
	}
	order, err := spec.TopologicalOrder()
	if err != nil {
		t.Fatalf("ProtocolSpecV3.TopologicalOrder(260 outgoing edges): %v", err)
	}
	if len(order) != 66 || order[0] != "s00" {
		t.Fatalf("unexpected topological order len=%d first=%q", len(order), order[0])
	}
}

func TestGovernanceOver1024Vetoes(t *testing.T) {
	scope := GovernanceEvidenceScope{
		GateID:             "accord-veto-1100",
		AuthorityID:        Hash("authority-1"),
		Purpose:            "test-vetoes-1100",
		ProtocolGeneration: 3,
	}
	rules := GovernanceRules{
		BallotMode:             BallotApproval,
		Privacy:                BallotPrivacyPublic,
		MinParticipationCount:  1,
		MinParticipationWeight: 1,
		MinApprovalCount:       1,
		MinApprovalWeight:      1,
		Veto: GovernanceVetoPolicy{
			Mode:              VetoBlocking,
			MaxVetoesPerActor: 32,
		},
	}
	opts := []GovernanceOption{
		{ID: "opt-vetoed", Priority: 1, BindingKind: BindingDisposition, BindingDisposition: DispositionContinue, BindingActionHash: Hash("act-1"), BindingCommitment: Hash("comm-1")},
		{ID: "opt-clean", Priority: 2, BindingKind: BindingDisposition, BindingDisposition: DispositionContinue, BindingActionHash: Hash("act-2"), BindingCommitment: Hash("comm-2")},
	}
	vetoes := make([]GovernanceVeto, 1100)
	for i := range vetoes {
		vetoes[i] = GovernanceVeto{
			Actor:       Hash(fmt.Sprintf("vetoer-%04d", i)),
			GrantID:     "grant-v",
			OptionID:    "opt-vetoed",
			ReasonHash:  Hash("veto-reason"),
			Height:      uint64(i + 1),
			ReceiptHash: Hash(fmt.Sprintf("receipt-%04d", i)),
		}
	}
	state := GovernanceBallotState{
		PublicVotes: []GovernancePublicVote{
			{
				Actor:         Hash("voter-1"),
				GrantID:       "grant-1",
				OptionID:      "opt-vetoed",
				Position:      BallotApprove,
				Weight:        10,
				RationaleHash: Hash("rat-1"),
				Height:        1,
				ReceiptHash:   Hash("vr-1"),
			},
			{
				Actor:         Hash("voter-1"),
				GrantID:       "grant-1",
				OptionID:      "opt-clean",
				Position:      BallotApprove,
				Weight:        10,
				RationaleHash: Hash("rat-2"),
				Height:        2,
				ReceiptHash:   Hash("vr-2"),
			},
		},
		Vetoes: vetoes,
	}
	dec, err := EvaluateGovernance(rules, opts, state, nil, scope)
	if err != nil {
		t.Fatalf("EvaluateGovernance(1100 vetoes): %v", err)
	}
	if dec.Phase != AccordPhaseDecided || dec.WinningOptionID != "opt-clean" {
		t.Fatalf("EvaluateGovernance(1100 vetoes) = phase=%s winner=%q, want decided/opt-clean", dec.Phase, dec.WinningOptionID)
	}
	var vetoedTally *OptionTally
	for i := range dec.Tallies {
		if dec.Tallies[i].OptionID == "opt-vetoed" {
			vetoedTally = &dec.Tallies[i]
			break
		}
	}
	if vetoedTally == nil || !vetoedTally.VetoEffective || len(vetoedTally.Vetoers) != 1100 {
		t.Fatalf("expected opt-vetoed to have 1100 vetoers and VetoEffective=true, got %+v", vetoedTally)
	}
}
