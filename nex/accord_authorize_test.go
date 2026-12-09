package nex

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func makeCompletedProtocolBundleWithSuccessors(t *testing.T, outcome TaskOutcome, witnessDissent bool, slotName, content string, successorSpecs []string) (ProtocolBundle, accordActor, accordActor) {
	t.Helper()
	f := newProtocolFixture(t)
	f.spec.Version = ProtocolVersionV2
	f.spec.Return.SuccessArtifacts = []string{slotName}
	f.spec.Return.FailureArtifacts = []string{slotName}
	f.spec.Return.AllowSuccessors = len(successorSpecs) > 0
	f.spec.DissentPolicy = "record"

	p, err := NewProtocol(f.spec)
	if err != nil {
		t.Fatalf("NewProtocol: %v", err)
	}
	artRef := testArtifactRef(content)
	switch outcome {
	case TaskIncomplete:
		protocolApply(t, p, f.owner, "", "admit", nil)
		cmd := p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "incomplete", "inc-1", f.spec.ReturnByHeight)
		cmd.Incomplete = &IncompleteReturn{
			ReasonHash: Hash("deadline closeout"),
			Artifacts:  []NamedArtifact{{Name: slotName, Ref: artRef}},
		}
		if _, err := p.Apply(cmd, Sign(f.owner, "protocol", cmd), cmd.Height); err != nil {
			t.Fatal(err)
		}
	case TaskAccepted:
		p = enterProtocol(t, f)
		protocolApply(t, p, f.worker, "worker", "report", func(c *ProtocolCommand) {
			c.Report = &WorkReport{
				Outcome: WorkCompleted, Stage: "work", ReasonHash: Hash("done"), Evidence: []string{artRef.Digest},
				Manifest: &EvidenceManifest{MethodHash: Hash("method"), Outputs: []NamedArtifact{{Name: slotName, Ref: artRef}}},
			}
		})
		reviewProtocol(t, p, f, witnessDissent)
		resolveProtocol(t, p, f, "accept")
		protocolApply(t, p, f.worker, "worker", "return", func(c *ProtocolCommand) {
			v := p.View()
			c.Return = &ReturnManifest{
				ResolutionHash: Hash(v.Resolution), ReviewsHash: Hash(v.Reviews),
				Evidence: []string{artRef.Digest}, Uncertainty: "checked",
				SafeAssumptions: []string{"bounded"}, Disposition: "continue",
				Artifacts:      []ReturnArtifact{{ID: slotName, Commitment: artRef.Digest, ReuseRestrictions: "cite"}},
				SuccessorSpecs: slices.Clone(successorSpecs),
			}
		})
	case TaskRejected:
		p = enterProtocol(t, f)
		protocolApply(t, p, f.worker, "worker", "report", func(c *ProtocolCommand) {
			c.Report = &WorkReport{
				Outcome: WorkFailedSafely, Stage: "work", ReasonHash: Hash("failed"), Evidence: []string{artRef.Digest},
				Manifest: &EvidenceManifest{MethodHash: Hash("method"), Outputs: []NamedArtifact{{Name: slotName, Ref: artRef}}},
			}
		})
		reviewProtocol(t, p, f, witnessDissent)
		resolveProtocol(t, p, f, "reject")
		protocolApply(t, p, f.owner, "owner", "return", func(c *ProtocolCommand) {
			v := p.View()
			c.Return = &ReturnManifest{
				ResolutionHash: Hash(v.Resolution), ReviewsHash: Hash(v.Reviews),
				Evidence: []string{artRef.Digest}, Uncertainty: "failure preserved",
				SafeAssumptions: []string{"retry"}, Disposition: "retry",
				Artifacts:      []ReturnArtifact{{ID: slotName, Commitment: artRef.Digest, ReuseRestrictions: "diag"}},
				SuccessorSpecs: slices.Clone(successorSpecs),
			}
		})
	default:
		t.Fatalf("unsupported outcome %q", outcome)
	}
	return p.Bundle(), accordActor{id: f.owner, pub: protocolPublic(f.owner)}, accordActor{id: f.witness, pub: protocolPublic(f.witness)}
}

func TestAccordEvidenceProtocolBundleProjectsSuccessorSpecs(t *testing.T) {
	fx := newAccordFixture(t)
	succA := makeDownstreamProtocolSpec(t, fx.release, fx.sre, fx.safety, "succ-a-v2", "release/succ-a")
	succB := makeDownstreamProtocolSpec(t, fx.release, fx.sre, fx.safety, "succ-b-v2", "release/succ-b")
	idA, idB := Hash(succA), Hash(succB)
	unsorted := []string{idB, idA}
	if idB < idA {
		unsorted = []string{idA, idB}
	}
	wantSorted := slices.Clone(unsorted)
	slices.Sort(wantSorted)

	upstreamWithSucc, _, _ := makeCompletedProtocolBundleWithSuccessors(t, TaskAccepted, false, "report", "with-succ", unsorted)
	upstreamNoSucc, _, _ := makeCompletedProtocolBundleWithSuccessors(t, TaskAccepted, false, "report", "no-succ", nil)

	fx.spec.Roles = append(fx.spec.Roles, AccordRoleGrant{
		ID: "release-attest", Actor: fx.release.pub.ID(), Scope: fx.spec.Scope,
		Permissions: []AccordPermission{AccordPermitAttest}, ExpiresAtHeight: 10, LimitsHash: Hash("attest"),
	})
	fx.spec.Evidence = []EvidenceSlot{
		{
			ID: "with-succ", Kind: EvidenceProtocolBundle,
			ProtocolID: Hash(upstreamWithSucc.Spec), ExpectedAuthority: upstreamWithSucc.Spec.Initiator,
			ExpectedHead: upstreamWithSucc.Events[len(upstreamWithSucc.Events)-1].ReceiptHash,
		},
		{
			ID: "no-succ", Kind: EvidenceProtocolBundle,
			ProtocolID: Hash(upstreamNoSucc.Spec), ExpectedAuthority: upstreamNoSucc.Spec.Initiator,
			ExpectedHead: upstreamNoSucc.Events[len(upstreamNoSucc.Events)-1].ReceiptHash,
		},
	}

	a, err := NewAccord(fx.spec)
	if err != nil {
		t.Fatalf("NewAccord: %v", err)
	}
	accordMustApply(t, a, fx.release, "release-attest", "attest", "att-1", 1, func(c *AccordCommand) {
		c.Attest = &AttestPayload{EvidenceID: "with-succ", Protocol: &upstreamWithSucc}
	})
	head := accordMustApply(t, a, fx.release, "release-attest", "attest", "att-2", 2, func(c *AccordCommand) {
		c.Attest = &AttestPayload{EvidenceID: "no-succ", Protocol: &upstreamNoSucc}
	})

	view := a.View()
	byID := map[string]VerifiedEvidenceFact{}
	for _, f := range view.Evidence {
		byID[f.EvidenceID] = f
	}
	if !slices.Equal(byID["with-succ"].SuccessorSpecs, wantSorted) {
		t.Fatalf("with-succ SuccessorSpecs=%v want %v", byID["with-succ"].SuccessorSpecs, wantSorted)
	}
	if len(byID["no-succ"].SuccessorSpecs) != 0 {
		t.Fatalf("no-succ expected nil SuccessorSpecs, got %v", byID["no-succ"].SuccessorSpecs)
	}
	rawNoSucc, err := json.Marshal(byID["no-succ"])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawNoSucc, []byte(`"successor_specs"`)) {
		t.Fatalf("empty SuccessorSpecs should be omitted in JSON: %s", rawNoSucc)
	}

	// Mutating returned view must not alias Accord's internal fact slice.
	byID["with-succ"].SuccessorSpecs[0] = "MUTATED"
	replayed, err := VerifyAccordBundle(a.Bundle(), view.ID, head)
	if err != nil {
		t.Fatalf("VerifyAccordBundle: %v", err)
	}
	for _, f := range replayed.Evidence {
		if f.EvidenceID == "with-succ" && !slices.Equal(f.SuccessorSpecs, wantSorted) {
			t.Fatalf("replayed SuccessorSpecs=%v want %v", f.SuccessorSpecs, wantSorted)
		}
	}
}

func TestAccordEvidenceProtocolBundleAllGuards(t *testing.T) {
	fx := newAccordFixture(t)
	acceptedB, accOwner, accWit := makeCompletedProtocolBundleWithSuccessors(t, TaskAccepted, false, "report", "clean-payload", nil)
	rejectedB, _, rejWit := makeCompletedProtocolBundleWithSuccessors(t, TaskRejected, true, "diag", "dissent-payload", nil)
	incompleteB, _, _ := makeCompletedProtocolBundleWithSuccessors(t, TaskIncomplete, false, "partial", "inc-payload", nil)

	fx.spec.Roles = append(fx.spec.Roles, AccordRoleGrant{
		ID: "release-attest", Actor: fx.release.pub.ID(), Scope: fx.spec.Scope,
		Permissions: []AccordPermission{AccordPermitAttest}, ExpiresAtHeight: 10, LimitsHash: Hash("attest"),
	})
	fx.spec.Evidence = []EvidenceSlot{
		{
			ID: "acc", Kind: EvidenceProtocolBundle,
			ProtocolID: Hash(acceptedB.Spec), ExpectedAuthority: acceptedB.Spec.Initiator,
			RequiredAttester: fx.release.pub.ID(), // unpinned ExpectedHead -> delegated to RequiredAttester
		},
		{
			ID: "rej", Kind: EvidenceProtocolBundle,
			ProtocolID: Hash(rejectedB.Spec), ExpectedAuthority: rejectedB.Spec.Initiator,
			ExpectedHead: rejectedB.Events[len(rejectedB.Events)-1].ReceiptHash,
		},
		{
			ID: "inc", Kind: EvidenceProtocolBundle,
			ProtocolID: Hash(incompleteB.Spec), ExpectedAuthority: incompleteB.Spec.Initiator,
			ExpectedHead: incompleteB.Events[len(incompleteB.Events)-1].ReceiptHash,
		},
	}

	// GuardMinGeneration MUST be rejected on EvidenceProtocolBundle.
	badSpec := cloneAccordSpec(fx.spec)
	badSpec.Options[0].Guard = OptionGuard{
		AllOf: []EvidencePredicate{{EvidenceID: "acc", Op: GuardMinGeneration, MinGeneration: 1}},
	}
	if _, err := NewAccord(badSpec); !errors.Is(err, ErrAccordSpec) {
		t.Fatalf("expected ErrAccordSpec for GuardMinGeneration on EvidenceProtocolBundle, got %v", err)
	}

	// Exercise every supported GuardOp on EvidenceProtocolBundle.
	fx.spec.Options[0].Guard = OptionGuard{
		AllOf: []EvidencePredicate{
			{EvidenceID: "acc", Op: GuardAttested},
			{EvidenceID: "acc", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskAccepted}},
			{EvidenceID: "acc", Op: GuardArtifactSlot, Outcomes: []TaskOutcome{TaskAccepted}, Slot: "report", Digest: testArtifactRef("clean-payload").Digest},
			{EvidenceID: "acc", Op: GuardNoWitnessDissent},
			{EvidenceID: "acc", Op: GuardWitnessReviewed, ActorID: accWit.pub.ID()},
			{EvidenceID: "acc", Op: GuardWitnessApproved, ActorID: accWit.pub.ID()},
			{EvidenceID: "acc", Op: GuardParticipantPresent, ActorID: accWit.pub.ID()},
			{EvidenceID: "acc", Op: GuardAuthorityMatch, ActorID: accOwner.pub.ID()},
			{EvidenceID: "acc", Op: GuardDispositionIn, Dispositions: []string{"continue"}},
			{EvidenceID: "inc", Op: GuardNotAttested},
		},
	}
	fx.spec.Options[1].Guard = OptionGuard{
		AllOf: []EvidencePredicate{
			{EvidenceID: "rej", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskRejected}},
			{EvidenceID: "rej", Op: GuardHasWitnessDissent},
			{EvidenceID: "rej", Op: GuardWitnessReviewed, ActorID: rejWit.pub.ID()},
			{EvidenceID: "rej", Op: GuardDispositionIn, Dispositions: []string{"retry"}},
			{EvidenceID: "rej", Op: GuardArtifactSlot, Outcomes: []TaskOutcome{TaskRejected}, Slot: "diag"},
		},
		AnyOf: []EvidencePredicate{
			{EvidenceID: "inc", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskIncomplete}},
			{EvidenceID: "acc", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskAccepted}},
		},
	}
	fx.spec.Options[2].Guard = OptionGuard{
		AllOf: []EvidencePredicate{
			{EvidenceID: "rej", Op: GuardWitnessApproved, ActorID: rejWit.pub.ID()}, // fails because rejWit dissented
		},
	}

	a, err := NewAccord(fx.spec)
	if err != nil {
		t.Fatalf("NewAccord: %v", err)
	}
	accordMustApply(t, a, fx.release, "release-attest", "attest", "att-acc", 1, func(c *AccordCommand) {
		c.Attest = &AttestPayload{EvidenceID: "acc", Protocol: &acceptedB}
	})
	accordMustApply(t, a, fx.release, "release-attest", "attest", "att-rej", 2, func(c *AccordCommand) {
		c.Attest = &AttestPayload{EvidenceID: "rej", Protocol: &rejectedB}
	})

	byOpt := map[string]OptionGuardStatus{}
	for _, g := range a.EvaluateGuards() {
		byOpt[g.OptionID] = g
	}
	if !byOpt["full-rollout"].Passed {
		t.Fatalf("full-rollout guard failed unexpectedly: %+v", byOpt["full-rollout"])
	}
	if !byOpt["canary-rollout"].Passed {
		t.Fatalf("canary-rollout guard failed unexpectedly: %+v", byOpt["canary-rollout"])
	}
	if byOpt["hold-release"].Passed || byOpt["hold-release"].FailedPredicates[0].Reason != "witness_dissented" {
		t.Fatalf("hold-release should fail with witness_dissented: %+v", byOpt["hold-release"])
	}

	// Attesting incomplete bundle flips GuardNotAttested on full-rollout to fail.
	accordMustApply(t, a, fx.release, "release-attest", "attest", "att-inc", 3, func(c *AccordCommand) {
		c.Attest = &AttestPayload{EvidenceID: "inc", Protocol: &incompleteB}
	})
	for _, g := range a.EvaluateGuards() {
		if g.OptionID == "full-rollout" && (g.Passed || g.FailedPredicates[0].Reason != "evidence_already_attested") {
			t.Fatalf("expected evidence_already_attested after inc attestation: %+v", g)
		}
	}
}

func TestAccordAuthorizeHelpersCoverage(t *testing.T) {
	// 1. ProtocolSpec binding -> AuthorizeProtocolFromAccord & CreateProtocolFromAccord
	t.Run("protocol_spec", func(t *testing.T) {
		fx := newAccordFixture(t)
		a, err := NewAccord(fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		// While open, all authorizers fail closed with ErrAccordBinding.
		if _, _, err := AuthorizeProtocolFromAccord(a.Bundle(), a.View().ID, a.View().Head, fx.canSpec); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("open accord authorized protocol: %v", err)
		}
		for _, voter := range []struct {
			act   accordActor
			grant string
		}{{fx.release, "release-vote"}, {fx.sre, "sre-vote"}, {fx.safety, "safety-vote"}} {
			accordMustApply(t, a, voter.act, voter.grant, "vote", "v-"+voter.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: Hash("go")}
			})
		}
		head := accordMustApply(t, a, fx.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		b := a.Bundle()
		id := a.View().ID

		p, view, err := AuthorizeProtocolFromAccord(b, id, head, fx.canSpec)
		if err != nil || p.View().ID != Hash(fx.canSpec) || view.Phase != AccordPhaseDecided {
			t.Fatalf("AuthorizeProtocolFromAccord got p=%v view=%+v err=%v", p, view, err)
		}
		if _, _, err := AuthorizeProtocolFromAccord(b, id, head, fx.fullSpec); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("wrong spec expected ErrAccordBinding, got %v", err)
		}
		v1Spec := cloneProtocolSpec(fx.canSpec)
		v1Spec.Version = ProtocolVersion
		if _, _, err := AuthorizeProtocolFromAccord(b, id, head, v1Spec); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("v1 spec expected ErrAccordBinding, got %v", err)
		}
		if _, _, err := AuthorizeProtocolFromAccord(b, id, Hash("wrong-head"), fx.canSpec); !errors.Is(err, ErrAccordStale) {
			t.Fatalf("wrong head expected ErrAccordStale, got %v", err)
		}
		if _, err := AuthorizeTaskFromAccord(b, id, head, fx.taskSpec); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("wrong kind AuthorizeTaskFromAccord expected ErrAccordBinding, got %v", err)
		}
		if _, err := AuthorizeDispositionFromAccord(b, id, head, "hold", Hash("hold-action"), Hash("hold-params")); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("wrong kind AuthorizeDispositionFromAccord expected ErrAccordBinding, got %v", err)
		}

		// CreateProtocolFromAccord
		if _, _, err := CreateProtocolFromAccord(nil, b, id, head); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("nil store expected ErrAccordBinding, got %v", err)
		}
		pStore, err := OpenProtocolStore(filepath.Join(t.TempDir(), "protocols"), bytes.Repeat([]byte{91}, 32))
		if err != nil {
			t.Fatal(err)
		}
		pid, _, err := CreateProtocolFromAccord(pStore, b, id, head)
		if err != nil || pid != Hash(fx.canSpec) {
			t.Fatalf("CreateProtocolFromAccord got pid=%s err=%v", pid, err)
		}
		if _, _, err := CreateProtocolFromAccord(pStore, b, id, head); !errors.Is(err, ErrExists) {
			t.Fatalf("duplicate CreateProtocolFromAccord expected ErrExists, got %v", err)
		}
	})

	// 2. TaskSpec binding -> AuthorizeTaskFromAccord
	t.Run("task_spec", func(t *testing.T) {
		fx := newAccordFixture(t)
		fx.spec.Options = []AccordOption{
			{ID: "run-task", Title: "Authorize task", Binding: OptionBinding{Kind: BindingTaskSpec, TaskSpec: &fx.taskSpec}},
		}
		a, err := NewAccord(fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, voter := range []struct {
			act   accordActor
			grant string
		}{{fx.release, "release-vote"}, {fx.sre, "sre-vote"}, {fx.safety, "safety-vote"}} {
			accordMustApply(t, a, voter.act, voter.grant, "vote", "v-"+voter.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "run-task", Position: BallotApprove, RationaleHash: Hash("go")}
			})
		}
		head := accordMustApply(t, a, fx.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		b := a.Bundle()
		id := a.View().ID

		if _, err := AuthorizeTaskFromAccord(b, id, head, fx.taskSpec); err != nil {
			t.Fatalf("AuthorizeTaskFromAccord: %v", err)
		}
		wrongTask := cloneTaskSpec(fx.taskSpec)
		wrongTask.Nonce = "tampered-task"
		if _, err := AuthorizeTaskFromAccord(b, id, head, wrongTask); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("mismatched task expected ErrAccordBinding, got %v", err)
		}
		if _, _, err := CreateProtocolFromAccord(nil, b, id, head); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("wrong kind CreateProtocolFromAccord expected ErrAccordBinding, got %v", err)
		}
	})

	// 3. Disposition binding -> AuthorizeDispositionFromAccord (with and without ParametersHash)
	t.Run("disposition", func(t *testing.T) {
		fx := newAccordFixture(t)
		fx.spec.Options = []AccordOption{
			{
				ID: "hold-no-params", Title: "Hold without params",
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash("hold-act")},
			},
		}
		a, err := NewAccord(fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, voter := range []struct {
			act   accordActor
			grant string
		}{{fx.release, "release-vote"}, {fx.sre, "sre-vote"}, {fx.safety, "safety-vote"}} {
			accordMustApply(t, a, voter.act, voter.grant, "vote", "v-"+voter.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "hold-no-params", Position: BallotApprove, RationaleHash: Hash("hold")}
			})
		}
		head := accordMustApply(t, a, fx.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		b := a.Bundle()
		id := a.View().ID

		if _, err := AuthorizeDispositionFromAccord(b, id, head, "hold", Hash("hold-act"), ""); err != nil {
			t.Fatalf("AuthorizeDispositionFromAccord(empty params): %v", err)
		}
		if _, err := AuthorizeDispositionFromAccord(b, id, head, "hold", Hash("hold-act"), Hash("extra")); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("unexpected params expected ErrAccordBinding, got %v", err)
		}
		if _, err := AuthorizeDispositionFromAccord(b, id, head, "invalid", Hash("hold-act"), ""); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("invalid disposition expected ErrAccordBinding, got %v", err)
		}
	})
}

func TestAccordAuthorizeSuccessorsAndValidate(t *testing.T) {
	fx := newAccordFixture(t)
	succA := makeDownstreamProtocolSpec(t, fx.release, fx.sre, fx.safety, "succ-a-v2", "release/succ-a")
	succB := makeDownstreamProtocolSpec(t, fx.release, fx.sre, fx.safety, "succ-b-v2", "release/succ-b")
	unproposed := makeDownstreamProtocolSpec(t, fx.release, fx.sre, fx.safety, "unproposed-v2", "release/unproposed")

	// Unit tests for ValidateSuccessorSpecs & SuccessorSpecsCommitment.
	commitAB, err := SuccessorSpecsCommitment([]ProtocolSpec{succA, succB})
	if err != nil {
		t.Fatal(err)
	}
	commitBA, err := SuccessorSpecsCommitment([]ProtocolSpec{succB, succA})
	if err != nil {
		t.Fatal(err)
	}
	if commitAB != commitBA || !protocolHash(commitAB) {
		t.Fatalf("SuccessorSpecsCommitment not canonical: %s vs %s", commitAB, commitBA)
	}
	if _, err := SuccessorSpecsCommitment(nil); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("empty commitment expected ErrAccordBinding, got %v", err)
	}
	if _, err := SuccessorSpecsCommitment([]ProtocolSpec{succA, succA}); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("duplicate commitment expected ErrAccordBinding, got %v", err)
	}

	proposed := []string{Hash(succA), Hash(succB)}
	if err := ValidateSuccessorSpecs(proposed, []ProtocolSpec{succA}); err != nil {
		t.Fatalf("valid subset rejected: %v", err)
	}
	if err := ValidateSuccessorSpecs(proposed, []ProtocolSpec{succA, succB}); err != nil {
		t.Fatalf("valid full set rejected: %v", err)
	}
	if err := ValidateSuccessorSpecs(proposed, []ProtocolSpec{unproposed}); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("unproposed spec expected ErrAccordBinding, got %v", err)
	}
	if err := ValidateSuccessorSpecs(proposed, nil); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("empty specs expected ErrAccordBinding, got %v", err)
	}
	if err := ValidateSuccessorSpecs(proposed, []ProtocolSpec{succA, succA}); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("duplicate specs expected ErrAccordBinding, got %v", err)
	}
	if err := ValidateSuccessorSpecs([]string{"not-a-hash"}, []ProtocolSpec{succA}); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("malformed proposed hash expected ErrAccordBinding, got %v", err)
	}
	v1Succ := cloneProtocolSpec(succA)
	v1Succ.Version = ProtocolVersion
	if err := ValidateSuccessorSpecs([]string{Hash(v1Succ)}, []ProtocolSpec{v1Succ}); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("v1 successor expected ErrAccordBinding, got %v", err)
	}

	upstreamBundle, _, _ := makeCompletedProtocolBundleWithSuccessors(t, TaskAccepted, false, "report", "upstream", proposed)

	// Mode A: Accord decides BindingProtocolSpec matching one proposed successor.
	t.Run("binding_protocol_spec", func(t *testing.T) {
		fxA := newAccordFixture(t)
		fxA.spec.Roles = append(fxA.spec.Roles, AccordRoleGrant{
			ID: "release-attest", Actor: fxA.release.pub.ID(), Scope: fxA.spec.Scope,
			Permissions: []AccordPermission{AccordPermitAttest}, ExpiresAtHeight: 10, LimitsHash: Hash("att"),
		})
		fxA.spec.Evidence = []EvidenceSlot{{
			ID: "up", Kind: EvidenceProtocolBundle,
			ProtocolID: Hash(upstreamBundle.Spec), ExpectedAuthority: upstreamBundle.Spec.Initiator,
			ExpectedHead: upstreamBundle.Events[len(upstreamBundle.Events)-1].ReceiptHash,
		}}
		fxA.spec.Options = []AccordOption{
			{ID: "pick-a", Title: "Run successor A", Binding: OptionBinding{Kind: BindingProtocolSpec, ProtocolSpec: &succA}},
			{ID: "pick-unproposed", Title: "Run unproposed", Binding: OptionBinding{Kind: BindingProtocolSpec, ProtocolSpec: &unproposed}},
		}
		a, err := NewAccord(fxA.spec)
		if err != nil {
			t.Fatal(err)
		}
		accordMustApply(t, a, fxA.release, "release-attest", "attest", "att-up", 1, func(c *AccordCommand) {
			c.Attest = &AttestPayload{EvidenceID: "up", Protocol: &upstreamBundle}
		})
		for _, v := range []struct {
			act   accordActor
			grant string
		}{{fxA.release, "release-vote"}, {fxA.sre, "sre-vote"}, {fxA.safety, "safety-vote"}} {
			accordMustApply(t, a, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "pick-a", Position: BallotApprove, RationaleHash: Hash("ok")}
			})
		}
		head := accordMustApply(t, a, fxA.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		b := a.Bundle()
		id := a.View().ID

		protos, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "up", []ProtocolSpec{succA})
		if err != nil || len(protos) != 1 || protos[0].View().ID != Hash(succA) {
			t.Fatalf("AuthorizeSuccessorsFromAccord(pick-a) got %v err=%v", protos, err)
		}
		// Empty evidenceID collects across attested slots.
		if protos2, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "", []ProtocolSpec{succA}); err != nil || len(protos2) != 1 {
			t.Fatalf("AuthorizeSuccessorsFromAccord(empty evidenceID): %v", err)
		}
		// Rejects wrong evidenceID, wrong successor, multi-spec on BindingProtocolSpec.
		if _, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "missing-slot", []ProtocolSpec{succA}); !errors.Is(err, ErrAccordBinding) || !errors.Is(err, ErrAccordEvidence) {
			t.Fatalf("missing evidenceID expected ErrAccordBinding+ErrAccordEvidence, got %v", err)
		}
		if _, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "up", []ProtocolSpec{succB}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("unselected successor expected ErrAccordBinding, got %v", err)
		}
		if _, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "up", []ProtocolSpec{succA, succB}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("batch on BindingProtocolSpec expected ErrAccordBinding, got %v", err)
		}

		// Even if Accord decides on unproposed spec, AuthorizeSuccessorsFromAccord rejects because it wasn't proposed upstream!
		a2, err := NewAccord(fxA.spec)
		if err != nil {
			t.Fatal(err)
		}
		accordMustApply(t, a2, fxA.release, "release-attest", "attest", "att-up", 1, func(c *AccordCommand) {
			c.Attest = &AttestPayload{EvidenceID: "up", Protocol: &upstreamBundle}
		})
		for _, v := range []struct {
			act   accordActor
			grant string
		}{{fxA.release, "release-vote"}, {fxA.sre, "sre-vote"}, {fxA.safety, "safety-vote"}} {
			accordMustApply(t, a2, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "pick-unproposed", Position: BallotApprove, RationaleHash: Hash("ok")}
			})
		}
		head2 := accordMustApply(t, a2, fxA.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		if _, _, err := AuthorizeSuccessorsFromAccord(a2.Bundle(), a2.View().ID, head2, "up", []ProtocolSpec{unproposed}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("unproposed winning spec should fail AuthorizeSuccessorsFromAccord, got %v", err)
		}
	})

	// Mode B: Accord decides BindingDisposition ("continue") committing to batch of 2 proposed successors + CreateSuccessorsFromAccord + concurrent -race verification.
	t.Run("binding_disposition_batch_and_create", func(t *testing.T) {
		fxB := newAccordFixture(t)
		fxB.spec.Roles = append(fxB.spec.Roles, AccordRoleGrant{
			ID: "release-attest", Actor: fxB.release.pub.ID(), Scope: fxB.spec.Scope,
			Permissions: []AccordPermission{AccordPermitAttest}, ExpiresAtHeight: 10, LimitsHash: Hash("att"),
		})
		fxB.spec.Evidence = []EvidenceSlot{{
			ID: "up", Kind: EvidenceProtocolBundle,
			ProtocolID: Hash(upstreamBundle.Spec), ExpectedAuthority: upstreamBundle.Spec.Initiator,
			ExpectedHead: upstreamBundle.Events[len(upstreamBundle.Events)-1].ReceiptHash,
		}}
		fxB.spec.Options = []AccordOption{
			{
				ID: "fanout-ab", Title: "Continue with successors A and B",
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: commitAB},
			},
			{
				ID: "refuse-ab", Title: "Refuse successors",
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "refuse", ActionHash: commitAB},
			},
		}
		a, err := NewAccord(fxB.spec)
		if err != nil {
			t.Fatal(err)
		}
		accordMustApply(t, a, fxB.release, "release-attest", "attest", "att-up", 1, func(c *AccordCommand) {
			c.Attest = &AttestPayload{EvidenceID: "up", Protocol: &upstreamBundle}
		})
		for _, v := range []struct {
			act   accordActor
			grant string
		}{{fxB.release, "release-vote"}, {fxB.sre, "sre-vote"}, {fxB.safety, "safety-vote"}} {
			accordMustApply(t, a, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "fanout-ab", Position: BallotApprove, RationaleHash: Hash("fanout")}
			})
		}
		head := accordMustApply(t, a, fxB.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		b := a.Bundle()
		id := a.View().ID

		// Order-independent authorization of [succB, succA].
		protos, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "up", []ProtocolSpec{succB, succA})
		if err != nil || len(protos) != 2 {
			t.Fatalf("AuthorizeSuccessorsFromAccord(batch) got %v err=%v", protos, err)
		}
		// Subset mismatch against ActionHash rejected.
		if _, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "up", []ProtocolSpec{succA}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("partial batch expected ErrAccordBinding, got %v", err)
		}

		// CreateSuccessorsFromAccord persists both specs and propagates ErrExists on duplicate.
		if _, _, err := CreateSuccessorsFromAccord(nil, b, id, head, "up", []ProtocolSpec{succA, succB}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("nil store expected ErrAccordBinding, got %v", err)
		}
		pStore, err := OpenProtocolStore(filepath.Join(t.TempDir(), "succ-protocols"), bytes.Repeat([]byte{92}, 32))
		if err != nil {
			t.Fatal(err)
		}
		ids, _, err := CreateSuccessorsFromAccord(pStore, b, id, head, "up", []ProtocolSpec{succA, succB})
		if err != nil || len(ids) != 2 || ids[0] != Hash(succA) || ids[1] != Hash(succB) {
			t.Fatalf("CreateSuccessorsFromAccord got ids=%v err=%v", ids, err)
		}
		if _, _, err := CreateSuccessorsFromAccord(pStore, b, id, head, "up", []ProtocolSpec{succA, succB}); !errors.Is(err, ErrExists) {
			t.Fatalf("duplicate CreateSuccessorsFromAccord expected ErrExists, got %v", err)
		}

		// Concurrent -race offline verification.
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, err := AuthorizeSuccessorsFromAccord(b, id, head, "up", []ProtocolSpec{succA, succB}); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent AuthorizeSuccessorsFromAccord: %v", err)
		}

		// Refuse disposition MUST NOT authorize successors even with matching ActionHash.
		aRef, err := NewAccord(fxB.spec)
		if err != nil {
			t.Fatal(err)
		}
		accordMustApply(t, aRef, fxB.release, "release-attest", "attest", "att-up", 1, func(c *AccordCommand) {
			c.Attest = &AttestPayload{EvidenceID: "up", Protocol: &upstreamBundle}
		})
		for _, v := range []struct {
			act   accordActor
			grant string
		}{{fxB.release, "release-vote"}, {fxB.sre, "sre-vote"}, {fxB.safety, "safety-vote"}} {
			accordMustApply(t, aRef, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "refuse-ab", Position: BallotApprove, RationaleHash: Hash("refuse")}
			})
		}
		headRef := accordMustApply(t, aRef, fxB.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("refused")}
		})
		if _, _, err := AuthorizeSuccessorsFromAccord(aRef.Bundle(), aRef.View().ID, headRef, "up", []ProtocolSpec{succA, succB}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("refuse disposition should never authorize successors, got %v", err)
		}
	})
}
