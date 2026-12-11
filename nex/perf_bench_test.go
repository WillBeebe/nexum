package nex

import (
	"encoding/hex"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

func BenchmarkAccordApplyAndSnapshot200Votes(b *testing.B) {
	const numVoters = 200
	voters := make([]accordActor, numVoters)
	participants := make([]Public, numVoters)
	roles := make([]AccordRoleGrant, numVoters)
	for i := range numVoters {
		id, err := NewIdentity()
		if err != nil {
			b.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			b.Fatal(err)
		}
		voters[i] = accordActor{id: id, pub: pub}
		participants[i] = pub
		roles[i] = AccordRoleGrant{
			ID:              fmt.Sprintf("grant-%03d", i),
			Actor:           pub.ID(),
			Scope:           "bench/accord",
			DomainRoles:     []string{"voter"},
			Permissions:     []AccordPermission{AccordPermitVote, AccordPermitResolve},
			Weight:          1,
			ExpiresAtHeight: 2000,
			LimitsHash:      Hash("lim"),
		}
	}
	spec := AccordSpec{
		Version:      AccordVersion,
		Nonce:        "bench-accord-200",
		Purpose:      "Benchmark O(1) retry lookup and incremental eventsDigest",
		Scope:        "bench/accord",
		PolicyHash:   Hash("policy"),
		Participants: participants,
		Roles:        roles,
		Options: []AccordOption{
			{
				ID:       "opt-a",
				Title:    "Option A",
				Priority: 1,
				Binding: OptionBinding{
					Kind:           BindingDisposition,
					Disposition:    "continue",
					ActionHash:     Hash("act-a"),
					ParametersHash: Hash("par-a"),
				},
			},
			{
				ID:       "opt-b",
				Title:    "Option B",
				Priority: 2,
				Binding: OptionBinding{
					Kind:           BindingDisposition,
					Disposition:    "hold",
					ActionHash:     Hash("act-b"),
					ParametersHash: Hash("par-b"),
				},
			},
		},
		VoteByHeight:    1000,
		ResolveByHeight: 2000,
		Rules: DecisionRules{
			BallotMode:             BallotApproval,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   VetoPolicy{Mode: VetoDisabled},
			TieBreak:               TieBreakLowestPriority,
		},
		MaxEvents: numVoters + 16,
	}

	type signedVote struct {
		cmd AccordCommand
		sig []byte
		h   uint64
	}
	preSigned := make([]signedVote, numVoters)
	baseAcc, err := NewAccord(spec)
	if err != nil {
		b.Fatal(err)
	}
	for i := range numVoters {
		h := uint64(i + 1)
		cmd := baseAcc.Prepare(voters[i].pub.ID(), roles[i].ID, spec.Scope, "vote", fmt.Sprintf("vote-%03d", i), h)
		cmd.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("r")}
		sig, err := SignAccordCommand(voters[i].id, cmd)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := baseAcc.Apply(cmd, sig, h); err != nil {
			b.Fatal(err)
		}
		preSigned[i] = signedVote{cmd: cmd, sig: sig, h: h}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		acc, err := NewAccord(spec)
		if err != nil {
			b.Fatal(err)
		}
		for _, sv := range preSigned {
			if _, err := acc.Apply(sv.cmd, sv.sig, sv.h); err != nil {
				b.Fatal(err)
			}
			if snap := buildAccordSnapshot(acc); snap == nil {
				b.Fatal("nil snapshot")
			}
		}
	}
}

func BenchmarkEncryptTwoPhaseSealedBallot3072(b *testing.B) {
	priv, err := he.NewPaillier(he.DefaultPaillierBits)
	if err != nil {
		b.Fatal(err)
	}
	proposer, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	proposerPub, err := proposer.Public()
	if err != nil {
		b.Fatal(err)
	}
	voter, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	voterPub, err := voter.Public()
	if err != nil {
		b.Fatal(err)
	}
	freezeID, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	freezePub, err := freezeID.Public()
	if err != nil {
		b.Fatal(err)
	}
	tallyID, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	tallyPub, err := tallyID.Public()
	if err != nil {
		b.Fatal(err)
	}

	opts := make([]AccordOption, 4)
	choices := make(map[string]BallotPosition, 4)
	for i := range 4 {
		id := fmt.Sprintf("opt-%d", i)
		opts[i] = AccordOption{
			ID:       id,
			Title:    id,
			Priority: uint32(i + 1),
			Binding:  OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash(id), ParametersHash: Hash("p")},
		}
		if i == 0 {
			choices[id] = BallotApprove
		} else {
			choices[id] = BallotDissent
		}
	}

	spec := TwoPhaseSealedAccordSpec{
		AccordID:            "bench-tp-encrypt",
		Nonce:               "n1",
		Purpose:             "Benchmark two-phase sealed ballot encryption",
		Scope:               "bench/tp",
		Participants:        []Public{proposerPub, freezePub, tallyPub, voterPub},
		AuthorizedProposers: []string{proposerPub.ID()},
		FreezeAuthority:     freezePub.ID(),
		TallyAuthority:      tallyPub.ID(),
		PaillierPublicKey:   priv.N().Bytes(),
		Voters:              []TwoPhaseVoter{{Actor: voterPub.ID(), Weight: 2}},
		GenesisOptions:      opts,
		MinProposals:        0,
		MaxOptions:          8,
		ProposalCloseAt:     100,
		BallotMode:          BallotSingleChoice,
		TieBreak:            TieBreakLexicographicID,
		MinApprovalCount:    1,
		MinApprovalWeight:   1,
	}
	acc, err := NewTwoPhaseSealedAccord(spec)
	if err != nil {
		b.Fatal(err)
	}
	freeze, err := acc.FreezeProposals(freezeID, 100)
	if err != nil {
		b.Fatal(err)
	}
	rHash := Hash("bench-rationale")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := EncryptTwoPhaseSealedBallot(spec, freeze, voter, choices, rHash, int64(200+i)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTwoPhaseThresholdTally3072(b *testing.B) {
	pk, shares, err := he.GenerateThresholdKey(he.ThresholdParams{
		Bits:      he.DefaultThresholdPaillierBits,
		Threshold: 3,
		Total:     4,
	})
	if err != nil {
		b.Fatal(err)
	}
	authIDs := make([]Identity, 4)
	authPubs := make([]Public, 4)
	roster := make([]ThresholdAuthority, 4)
	for i := range 4 {
		id, err := NewIdentity()
		if err != nil {
			b.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			b.Fatal(err)
		}
		authIDs[i] = id
		authPubs[i] = pub
		roster[i] = ThresholdAuthority{Index: i + 1, Actor: pub.ID(), Public: pub}
	}
	freezerID, _ := NewIdentity()
	freezerPub, _ := freezerID.Public()
	tallyID, _ := NewIdentity()
	tallyPub, _ := tallyID.Public()
	proposerID, _ := NewIdentity()
	proposerPub, _ := proposerID.Public()
	voter1, _ := NewIdentity()
	v1Pub, _ := voter1.Public()
	voter2, _ := NewIdentity()
	v2Pub, _ := voter2.Public()

	opts := make([]AccordOption, 4)
	c1 := make(map[string]BallotPosition, 4)
	c2 := make(map[string]BallotPosition, 4)
	for i := range 4 {
		id := fmt.Sprintf("opt-%d", i)
		opts[i] = AccordOption{
			ID:       id,
			Title:    id,
			Priority: uint32(i + 1),
			Binding:  OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash(id), ParametersHash: Hash("p")},
		}
		if i == 0 {
			c1[id] = BallotApprove
			c2[id] = BallotApprove
		} else {
			c1[id] = BallotDissent
			c2[id] = BallotDissent
		}
	}
	participants := append([]Public{}, authPubs...)
	participants = append(participants, proposerPub, freezerPub, tallyPub, v1Pub, v2Pub)
	spec := TwoPhaseSealedAccordSpec{
		AccordID:             "bench-tp-threshold",
		Nonce:                "n2",
		Purpose:              "Benchmark two-phase threshold tally and verification",
		Scope:                "bench/tp-thresh",
		Participants:         participants,
		AuthorizedProposers:  []string{proposerPub.ID()},
		FreezeAuthority:      freezerPub.ID(),
		TallyAuthority:       tallyPub.ID(),
		PaillierPublicKey:    pk.NBytes(),
		ThresholdPublicKey:   pk,
		ThresholdAuthorities: roster,
		Voters:               []TwoPhaseVoter{{Actor: v1Pub.ID(), Weight: 2}, {Actor: v2Pub.ID(), Weight: 2}},
		GenesisOptions:       opts,
		MinProposals:         0,
		MaxOptions:           8,
		ProposalCloseAt:      100,
		BallotMode:           BallotSingleChoice,
		TieBreak:             TieBreakLexicographicID,
		MinApprovalCount:     1,
		MinApprovalWeight:    1,
	}
	acc, err := NewTwoPhaseSealedAccord(spec)
	if err != nil {
		b.Fatal(err)
	}
	freeze, err := acc.FreezeProposals(freezerID, 100)
	if err != nil {
		b.Fatal(err)
	}
	b1, err := EncryptTwoPhaseSealedBallot(spec, freeze, voter1, c1, Hash("r1"), 110)
	if err != nil {
		b.Fatal(err)
	}
	b2, err := EncryptTwoPhaseSealedBallot(spec, freeze, voter2, c2, Hash("r2"), 111)
	if err != nil {
		b.Fatal(err)
	}
	if err := acc.CastSealedBallot(b1); err != nil {
		b.Fatal(err)
	}
	if err := acc.CastSealedBallot(b2); err != nil {
		b.Fatal(err)
	}
	snap, err := PrepareTwoPhaseThresholdSnapshot(acc, pk)
	if err != nil {
		b.Fatal(err)
	}
	partials := make([]TwoPhaseThresholdPartialDecryption, 3)
	for i := range 3 {
		p, err := ComputeTwoPhaseThresholdPartial(pk, roster, snap, authIDs[i], shares[i], int64(200+i))
		if err != nil {
			b.Fatal(err)
		}
		partials[i] = p
	}
	bundle, err := FinalizeTwoPhaseThresholdTally(acc, pk, roster, partials, 0)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("ComputePartial_SingleAuth_4Opts16Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := ComputeTwoPhaseThresholdPartial(pk, roster, snap, authIDs[0], shares[0], int64(400+i)); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("FinalizeTally_3of4Auths_4Opts16Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			accFresh, err := NewTwoPhaseSealedAccord(spec)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := accFresh.FreezeProposals(freezerID, 100); err != nil {
				b.Fatal(err)
			}
			if err := accFresh.CastSealedBallot(b1); err != nil {
				b.Fatal(err)
			}
			if err := accFresh.CastSealedBallot(b2); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			if _, err := FinalizeTwoPhaseThresholdTally(accFresh, pk, roster, partials, 0); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("VerifyTwoPhaseThresholdAccord_3of4Auths_16Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := VerifyTwoPhaseThresholdAccord(bundle); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkVerifyProtocolV3TranscriptCausalSoD(b *testing.B) {
	const numStages = 10
	workers := make([]Identity, numStages)
	workerPubs := make([]Public, numStages)
	reviewers1 := make([]Identity, numStages)
	rev1Pubs := make([]Public, numStages)
	reviewers2 := make([]Identity, numStages)
	rev2Pubs := make([]Public, numStages)
	for i := range numStages {
		w, _ := NewIdentity()
		wp, _ := w.Public()
		r1, _ := NewIdentity()
		r1p, _ := r1.Public()
		r2, _ := NewIdentity()
		r2p, _ := r2.Public()
		workers[i], workerPubs[i] = w, wp
		reviewers1[i], rev1Pubs[i] = r1, r1p
		reviewers2[i], rev2Pubs[i] = r2, r2p
	}
	decider, _ := NewIdentity()
	deciderPub, _ := decider.Public()

	g := NewEmptyCausalSoDGraph(CausalSoDPolicy{RequireCrossFamilyAllStages: true})
	participants := []Public{deciderPub}
	stages := make([]StageSpec, numStages)
	var transitions []TransitionRule
	for i := range numStages {
		_ = g.RegisterActor(ActorIdentity{ID: workerPubs[i].ID(), PubKey: workerPubs[i].Signing, ModelFamily: "family-a"})
		_ = g.RegisterActor(ActorIdentity{ID: rev1Pubs[i].ID(), PubKey: rev1Pubs[i].Signing, ModelFamily: "family-b"})
		_ = g.RegisterActor(ActorIdentity{ID: rev2Pubs[i].ID(), PubKey: rev2Pubs[i].Signing, ModelFamily: "family-c"})
		participants = append(participants, workerPubs[i], rev1Pubs[i], rev2Pubs[i])
		sid := fmt.Sprintf("stage-%02d", i)
		stages[i] = StageSpec{
			ID:               sid,
			Name:             sid,
			Kind:             StageKindWork,
			Entry:            i == 0,
			Terminal:         i == numStages-1,
			AllowedWorkers:   []string{workerPubs[i].ID()},
			AllowedWitnesses: []string{rev1Pubs[i].ID(), rev2Pubs[i].ID()},
			AllowedDeciders:  []string{deciderPub.ID()},
			Quorum: &WitnessQuorum{
				RequiredM:                2,
				TotalN:                   2,
				RequiredFamilies:         2,
				RequireStrictCrossFamily: true,
			},
		}
		if i > 0 {
			transitions = append(transitions, TransitionRule{
				From:      fmt.Sprintf("stage-%02d", i-1),
				To:        sid,
				Condition: TransitionAlways,
			})
		}
	}
	_ = g.RegisterActor(ActorIdentity{ID: deciderPub.ID(), PubKey: deciderPub.Signing, ModelFamily: "family-b", IsCoordinator: true})

	spec := ProtocolSpecV3{
		Version:      3,
		ProtocolID:   "bench-v3-causal-sod",
		Nonce:        "n3",
		Purpose:      "Benchmark single-compile CausalSoD in VerifyProtocolV3Transcript",
		Participants: participants,
		Stages:       stages,
		Transitions:  transitions,
		ReviewPolicy: GradedReviewPolicy{
			MaxAllowedMajor: 0,
			BlockOnCritical: true,
			MinAverageScore: 0.7,
		},
		SoDValidator: NewCausalSoDValidator(g),
	}
	specDigest, err := spec.Digest()
	if err != nil {
		b.Fatal(err)
	}

	execStages := make([]StageExecution, numStages)
	var execTransitions []StageTransitionRecord
	for i := range numStages {
		sid := fmt.Sprintf("stage-%02d", i)
		rep, err := SignStageReport(workers[i], StageReport{
			ProtocolID:  spec.ProtocolID,
			SpecDigest:  specDigest,
			StageID:     sid,
			WorkerID:    workerPubs[i].ID(),
			ModelFamily: "family-a",
			Digest:      Hash("artifact-" + sid),
			Summary:     "ok",
			SubmittedAt: int64(100 + i),
		})
		if err != nil {
			b.Fatal(err)
		}
		ch, err := ComputeReviewChallengeDigest(spec, sid, rep.Digest)
		if err != nil {
			b.Fatal(err)
		}
		gr1, err := SignGradedReview(reviewers1[i], GradedReview{
			ProtocolID:      spec.ProtocolID,
			StageID:         sid,
			TargetDigest:    rep.Digest,
			ReviewerID:      rev1Pubs[i].ID(),
			ModelFamily:     "family-b",
			Severity:        SeverityMinor,
			Approve:         true,
			Score:           0.95,
			Assessment:      "verified",
			ChallengeDigest: ch,
		})
		if err != nil {
			b.Fatal(err)
		}
		gr2, err := SignGradedReview(reviewers2[i], GradedReview{
			ProtocolID:      spec.ProtocolID,
			StageID:         sid,
			TargetDigest:    rep.Digest,
			ReviewerID:      rev2Pubs[i].ID(),
			ModelFamily:     "family-c",
			Severity:        SeverityAdvisory,
			Approve:         true,
			Score:           0.92,
			Assessment:      "verified",
			ChallengeDigest: ch,
		})
		if err != nil {
			b.Fatal(err)
		}
		execStages[i] = StageExecution{
			StageID: sid,
			Report:  &rep,
			Reviews: []GradedReview{gr1, gr2},
			Status:  QuorumAccepted,
		}
		if i > 0 {
			tr, err := SignStageTransition(decider, StageTransitionRecord{
				ProtocolID: spec.ProtocolID,
				SpecDigest: specDigest,
				FromStage:  fmt.Sprintf("stage-%02d", i-1),
				ToStage:    sid,
				Condition:  TransitionAlways,
				DeciderID:  deciderPub.ID(),
				Timestamp:  int64(200 + i),
			})
			if err != nil {
				b.Fatal(err)
			}
			execTransitions = append(execTransitions, tr)
		}
	}
	tx := ProtocolV3Transcript{
		ProtocolID:  spec.ProtocolID,
		Stages:      execStages,
		Transitions: execTransitions,
	}

	if err := VerifyProtocolV3Transcript(spec, tx); err != nil {
		b.Fatalf("preflight VerifyProtocolV3Transcript failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyProtocolV3Transcript(spec, tx); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorityLogCommit40Checkpoints(b *testing.B) {
	ids := make([]Identity, 4)
	pubs := make([]Public, 4)
	for i := range 4 {
		id, err := NewIdentity()
		if err != nil {
			b.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			b.Fatal(err)
		}
		ids[i], pubs[i] = id, pub
	}
	set, err := NewAuthoritySetFromPublics(pubs)
	if err != nil {
		b.Fatal(err)
	}
	signers, err := SignersFromIdentities(ids)
	if err != nil {
		b.Fatal(err)
	}
	encKey := make([]byte, 32)
	for i := range encKey {
		encKey[i] = byte(i + 1)
	}
	cfg := AuthorityClusterConfig{
		ClusterID:   "bench-auth-cluster",
		Mode:        QuorumBFT,
		Authorities: set,
	}

	payloads := make([]CheckpointPayload, 40)
	for j := range 40 {
		objID := hex.EncodeToString([]byte{
			byte(j), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
			16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
		})
		payloads[j] = CheckpointPayload{
			Domain: CheckpointProtocol,
			Entries: []StateRootEntry{
				{Domain: CheckpointProtocol, ObjectID: objID, Head: Hash(fmt.Sprintf("head-%d", j))},
			},
			SummaryHash: Hash(fmt.Sprintf("sum-%d", j)),
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dir := filepath.Join(b.TempDir(), "authlog")
		log, err := OpenReplicatedAuthorityLog(dir, encKey, cfg)
		if err != nil {
			b.Fatal(err)
		}
		ts := time.Unix(1700000000, 0).UTC()
		for j := range 40 {
			if _, err := log.CommitCheckpoint(payloads[j], signers, ts.Add(time.Duration(j)*time.Second)); err != nil {
				b.Fatal(err)
			}
		}
		reopened, err := OpenReplicatedAuthorityLog(dir, encKey, cfg)
		if err != nil {
			b.Fatal(err)
		}
		if len(reopened.Checkpoints()) != 40 {
			b.Fatalf("got %d checkpoints, want 40", len(reopened.Checkpoints()))
		}
	}
}
