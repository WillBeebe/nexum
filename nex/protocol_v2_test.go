package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testArtifactRef(contents string) ArtifactRef {
	digest := sha256.Sum256([]byte(contents))
	return ArtifactRef{Digest: hex.EncodeToString(digest[:]), Size: uint64(len(contents)), MediaType: "text/plain"}
}

func TestProtocolV2ReviewedOutputBinding(t *testing.T) {
	f := newProtocolFixture(t)
	f.spec.Version = ProtocolVersionV2
	p := enterProtocol(t, f)
	answer := testArtifactRef("reviewed answer")
	report := &WorkReport{Outcome: WorkCompleted, Stage: "work", ReasonHash: Hash("reason"), Evidence: []string{Hash("evidence")}}
	command := p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "report", "worker-report", 5)
	command.Report = report
	rejectProtocolCommand(t, p, f.worker, command, ErrProtocolEvidence)
	report.Manifest = &EvidenceManifest{MethodHash: Hash("method"), Outputs: []NamedArtifact{{Name: "answer", Ref: answer}}}
	if _, err := p.Apply(command, Sign(f.worker, "protocol", command), command.Height); err != nil {
		t.Fatal(err)
	}
	reviewProtocol(t, p, f, false)
	resolveProtocol(t, p, f, "accept")
	command = p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "return", "worker-return", 8)
	manifest := manifestFor(p)
	command.Return = &manifest
	rejectProtocolCommand(t, p, f.worker, command, ErrProtocolEvidence)
	manifest.Artifacts[0].Commitment = answer.Digest
	head, err := p.Apply(command, Sign(f.worker, "protocol", command), command.Height)
	if err != nil {
		t.Fatal(err)
	}
	view, err := VerifyProtocolBundle(p.Bundle(), p.View().ID, head)
	if err != nil || view.Phase != "complete" || view.Report.Manifest.Outputs[0].Ref != answer {
		t.Fatal(view, err)
	}
}

func TestProtocolV1SigningEncoding(t *testing.T) {
	const legacy = `{"RequestID":"report","ProtocolID":"protocol","Head":"head","Actor":"worker","GrantID":"worker","Scope":"scope","Action":"report","Height":5,"Report":{"Outcome":"completed","Stage":"work","ReasonHash":"reason","Evidence":["evidence"],"Resources":null,"BreachClaims":null},"Review":null,"Resolution":null,"Return":null}`
	var command ProtocolCommand
	if err := json.Unmarshal([]byte(legacy), &command); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(command)
	if err != nil || string(encoded) != legacy {
		t.Fatalf("changed v1 signed encoding: %s %v", encoded, err)
	}
}

func TestProtocolV2IncompleteSurvivesReopen(t *testing.T) {
	f := newProtocolFixture(t)
	f.spec.Version = ProtocolVersionV2
	missing, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	missingID := protocolPublic(missing).ID()
	missingGrant := f.spec.Roles[2]
	missingGrant.ID = "silent-witness"
	missingGrant.Actor = missingID
	f.spec.Participants = append(f.spec.Participants, protocolPublic(missing))
	f.spec.Roles = append(f.spec.Roles, missingGrant)
	f.spec.RequiredWitnesses = append(f.spec.RequiredWitnesses, missingID)
	p := enterProtocolWithSilentWitness(t, f, missing)
	dir := filepath.Join(t.TempDir(), "store")
	key := bytes.Repeat([]byte{7}, 32)
	store, err := OpenProtocolStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(f.spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range p.Bundle().Events {
		if _, err := store.Apply(id, e.Command, e.Signature, e.Command.Height); err != nil {
			t.Fatal(err)
		}
	}
	closeout := &IncompleteReturn{ReasonHash: Hash("witness unavailable"), Artifacts: []NamedArtifact{{Name: "notes", Ref: testArtifactRef("partial notes")}}}
	command := p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "incomplete", "closeout", f.spec.ReturnByHeight-1)
	command.Incomplete = closeout
	if _, err := store.Apply(id, command, Sign(f.owner, "protocol", command), command.Height); !errors.Is(err, ErrProtocolAuthority) {
		t.Fatalf("early incomplete return: %v", err)
	}
	command.Height++
	sig := Sign(f.owner, "protocol", command)
	if _, err := store.Apply(id, command, sig, command.Height-1); !errors.Is(err, ErrProtocolStale) {
		t.Fatalf("signed height is not authoritative: %v", err)
	}
	head, err := store.Apply(id, command, sig, command.Height)
	if err != nil {
		t.Fatal(err)
	}
	store, err = OpenProtocolStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := store.Apply(id, command, sig, command.Height+1)
	if err != nil || retry != head {
		t.Fatal(retry, err)
	}
	bundle, err := store.Export(id)
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifyProtocolBundle(bundle, id, head)
	if err != nil || v.Phase != "incomplete" || v.Incomplete == nil || v.Return != nil || v.Resolution != nil {
		t.Fatal(v, err)
	}
	if !slices.Equal(v.Incomplete.MissingWitnesses, []string{missingID}) || !slices.Equal(v.Incomplete.MissingObligations, []string{"resolve", "return"}) || !v.Reviews[0].Review.Dissent || v.Incomplete.Artifacts[0] != closeout.Artifacts[0] {
		t.Fatal(v)
	}
}

func enterProtocolWithSilentWitness(t *testing.T, f protocolFixture, missing Identity) *Protocol {
	t.Helper()
	p, err := NewProtocol(f.spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, actor := range []Identity{f.owner, f.worker, f.witness, missing} {
		protocolApply(t, p, actor, "", "admit", nil)
	}
	protocolApply(t, p, f.owner, "owner", "commit", nil)
	reportProtocol(t, p, f, WorkSpecDefect)
	reviewProtocol(t, p, f, true)
	return p
}

func TestProtocolV2RejectsSharedSigningKey(t *testing.T) {
	f := newProtocolFixture(t)
	f.spec.Version = ProtocolVersionV2
	f.witness.Signing = f.worker.Signing
	witness := protocolPublic(f.witness)
	f.spec.Participants[2] = witness
	f.spec.Roles[2].Actor = witness.ID()
	f.spec.RequiredWitnesses[0] = witness.ID()
	if _, err := NewProtocol(f.spec); !errors.Is(err, ErrProtocolSpec) {
		t.Fatal(err)
	}
}

func TestArtifactRefVerifiesSizeAndDigest(t *testing.T) {
	ref := testArtifactRef("one")
	if err := ref.Verify(strings.NewReader("one")); err != nil {
		t.Fatal(err)
	}
	for _, contents := range []string{"", "two", "one extra"} {
		if err := ref.Verify(strings.NewReader(contents)); !errors.Is(err, ErrProtocolEvidence) {
			t.Fatalf("verified wrong bytes %q: %v", contents, err)
		}
	}
	badUTF8 := ref
	badUTF8.MediaType = "text/plain; a=\"\xff\""
	if err := badUTF8.Validate(); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("invalid UTF-8 media type accepted: %v", err)
	}
}

func TestProtocolStoreApplyV1RejectsV2(t *testing.T) {
	f := newProtocolFixture(t)
	store, err := OpenProtocolStore(filepath.Join(t.TempDir(), "store-v1-compat"), bytes.Repeat([]byte{13}, 32))
	if err != nil {
		t.Fatal(err)
	}

	// ApplyV1 advances a v1 agreement normally.
	v1ID, err := store.Create(f.spec)
	if err != nil {
		t.Fatal(err)
	}
	v1Cmd, err := store.Prepare(v1ID, protocolPublic(f.owner).ID(), "", "", "admit", "admit-v1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyV1(v1ID, v1Cmd, Sign(f.owner, "protocol", v1Cmd), 1); err != nil {
		t.Fatalf("ApplyV1 on v1 failed: %v", err)
	}

	// ApplyV1 refuses to advance a v2 agreement without mutating state.
	v2Spec := cloneProtocol(f.spec)
	v2Spec.Version = ProtocolVersionV2
	v2Spec.Nonce = "v2-rejected-by-applyv1"
	v2ID, err := store.Create(v2Spec)
	if err != nil {
		t.Fatal(err)
	}
	v2Cmd, err := store.Prepare(v2ID, protocolPublic(f.owner).ID(), "", "", "admit", "admit-v2", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyV1(v2ID, v2Cmd, Sign(f.owner, "protocol", v2Cmd), 1); !errors.Is(err, ErrProtocolAuthority) {
		t.Fatalf("ApplyV1 on v2 got %v, want ErrProtocolAuthority", err)
	}
	view, err := store.View(v2ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Admitted) != 0 || view.Head != v2ID {
		t.Fatalf("rejected ApplyV1 mutated v2 state: %+v", view)
	}
}

func TestDispositionConstantsWireCompatibilityAndSubsets(t *testing.T) {
	// Verify exact wire strings for all six disposition constants.
	wantWire := map[string]string{
		DispositionContinue:    "continue",
		DispositionRetry:       "retry",
		DispositionRenegotiate: "renegotiate",
		DispositionRefuse:      "refuse",
		DispositionHold:        "hold",
		DispositionRemediate:   "remediate",
	}
	for got, want := range wantWire {
		if got != want {
			t.Fatalf("disposition constant = %q, want %q", got, want)
		}
	}

	protocolDispositions := []string{
		DispositionContinue,
		DispositionRetry,
		DispositionRenegotiate,
		DispositionRefuse,
	}
	accordOnlyDispositions := []string{
		DispositionHold,
		DispositionRemediate,
	}

	// ProtocolSpec.Return.AllowedDisposition accepts all 4 protocol dispositions.
	f := newProtocolFixture(t)
	f.spec.Version = ProtocolVersionV2
	f.spec.Return.AllowedDisposition = slices.Clone(protocolDispositions)
	if _, err := NewProtocol(f.spec); err != nil {
		t.Fatalf("NewProtocol with 4 protocol dispositions failed: %v", err)
	}

	// ProtocolSpec.Return.AllowedDisposition rejects Accord-only dispositions.
	for _, d := range accordOnlyDispositions {
		bad := cloneProtocol(f.spec)
		bad.Return.AllowedDisposition = []string{d}
		if _, err := NewProtocol(bad); !errors.Is(err, ErrProtocolSpec) {
			t.Fatalf("NewProtocol accepted Accord-only disposition %q: err=%v, want ErrProtocolSpec", d, err)
		}
	}

	// Accord GuardDispositionIn accepts the 4 protocol dispositions and rejects Accord-only ones.
	fx := newAccordFixture(t)
	fx.spec.Evidence = []EvidenceSlot{{
		ID:                "upstream",
		Kind:              EvidenceProtocolBundle,
		ProtocolID:        Hash("proto"),
		ExpectedAuthority: fx.release.pub.ID(),
		ExpectedHead:      Hash("head"),
		RequiredAttester:  "",
	}}
	fx.spec.Roles = append(fx.spec.Roles, AccordRoleGrant{
		ID: "release-attest", Actor: fx.release.pub.ID(), Scope: fx.spec.Scope,
		Permissions: []AccordPermission{AccordPermitAttest}, ExpiresAtHeight: 10, LimitsHash: Hash("att"),
	})
	fx.spec.Options = []AccordOption{{
		ID:    "opt-guard",
		Title: "Protocol disposition guard",
		Guard: OptionGuard{AllOf: []EvidencePredicate{{
			EvidenceID:   "upstream",
			Op:           GuardDispositionIn,
			Dispositions: slices.Clone(protocolDispositions),
		}}},
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: DispositionContinue,
			ActionHash:  Hash("act"),
		},
	}}
	if _, err := NewAccord(fx.spec); err != nil {
		t.Fatalf("NewAccord with 4 protocol GuardDispositionIn values failed: %v", err)
	}
	for _, d := range accordOnlyDispositions {
		bad := cloneAccordSpec(fx.spec)
		bad.Options[0].Guard.AllOf[0].Dispositions = []string{d}
		if _, err := NewAccord(bad); !errors.Is(err, ErrAccordSpec) {
			t.Fatalf("NewAccord accepted Accord-only GuardDispositionIn %q: err=%v, want ErrAccordSpec", d, err)
		}
	}

	// OptionBinding.Disposition accepts all 6 dispositions with identical commitments to raw strings.
	allDispositions := append(slices.Clone(protocolDispositions), accordOnlyDispositions...)
	for _, d := range allDispositions {
		spec := cloneAccordSpec(fx.spec)
		spec.Options = []AccordOption{{
			ID:    "opt-" + d,
			Title: "Bind " + d,
			Binding: OptionBinding{
				Kind:           BindingDisposition,
				Disposition:    d,
				ActionHash:     Hash("action:" + d),
				ParametersHash: Hash("params:" + d),
			},
		}}
		if _, err := NewAccord(spec); err != nil {
			t.Fatalf("NewAccord rejected valid OptionBinding disposition %q: %v", d, err)
		}
		rawBinding := OptionBinding{
			Kind:           BindingDisposition,
			Disposition:    wantWire[d],
			ActionHash:     Hash("action:" + d),
			ParametersHash: Hash("params:" + d),
		}
		if got, want := spec.Options[0].Binding.Commitment(), rawBinding.Commitment(); got == "" || got != want {
			t.Fatalf("OptionBinding.Commitment(%q) = %q, want %q", d, got, want)
		}
	}

	// Unknown disposition string is still rejected by OptionBinding validation.
	badBindingSpec := cloneAccordSpec(fx.spec)
	badBindingSpec.Options = []AccordOption{{
		ID:    "opt-unknown",
		Title: "Unknown disposition",
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: "defer",
			ActionHash:  Hash("act"),
		},
	}}
	if _, err := NewAccord(badBindingSpec); !errors.Is(err, ErrAccordSpec) {
		t.Fatalf("NewAccord accepted unknown disposition: err=%v, want ErrAccordSpec", err)
	}
}

func TestProtocolV2CompletedWorkRejectedCloseoutArtifactSlots(t *testing.T) {
	// Verify validateReturnedOutputs fails closed if called with a nil manifest.
	if err := validateReturnedOutputs(ReturnManifest{
		Artifacts: []ReturnArtifact{{ID: "output", Commitment: Hash("out"), ReuseRestrictions: "cite"}},
	}, nil); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("validateReturnedOutputs(nil) got %v, want ErrProtocolEvidence", err)
	}

	for _, resolutionOutcome := range []string{"reject", "breach"} {
		t.Run(resolutionOutcome, func(t *testing.T) {
			f := newProtocolFixture(t)
			f.spec.Version = ProtocolVersionV2
			f.spec.DissentPolicy = "block"
			f.spec.Return = ReturnRequirements{
				SuccessArtifacts:   []string{"output"},
				FailureArtifacts:   []string{"partial"},
				AllowedDisposition: []string{DispositionContinue, DispositionRetry, DispositionRenegotiate, DispositionRefuse},
				AllowSuccessors:    true,
			}
			p := enterProtocol(t, f)

			outputRef := testArtifactRef("candidate completed output")
			partialRef := testArtifactRef("post-rejection diagnostic partial")

			// WorkCompleted in v2 requires SuccessArtifacts ("output") in WorkReport.Manifest.Outputs.
			badReport := p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "report", "missing-output", 5)
			badReport.Report = &WorkReport{
				Outcome:    WorkCompleted,
				Stage:      "work",
				ReasonHash: Hash("completed"),
				Evidence:   []string{outputRef.Digest},
				Manifest: &EvidenceManifest{
					MethodHash: Hash("method"),
					Outputs:    []NamedArtifact{{Name: "partial", Ref: partialRef}},
				},
			}
			rejectProtocolCommand(t, p, f.worker, badReport, ErrProtocolEvidence)

			// Worker reports WorkCompleted with only SuccessArtifacts ("output") in Manifest.Outputs.
			protocolApply(t, p, f.worker, "worker", "report", func(c *ProtocolCommand) {
				c.Report = &WorkReport{
					Outcome:    WorkCompleted,
					Stage:      "work",
					ReasonHash: Hash("completed"),
					Evidence:   []string{outputRef.Digest},
					Manifest: &EvidenceManifest{
						MethodHash: Hash("method"),
						Outputs:    []NamedArtifact{{Name: "output", Ref: outputRef}},
					},
				}
			})

			// Witness dissents; under DissentPolicy "block", "accept" must be refused.
			reviewProtocol(t, p, f, true)
			acceptCmd := p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "resolve", "blocked-accept", p.View().Height+1)
			acceptCmd.Resolution = &Resolution{
				ReportHash: Hash(p.View().Report),
				Outcome:    "accept",
				ReasonHash: Hash("try-accept"),
			}
			rejectProtocolCommand(t, p, f.owner, acceptCmd, ErrProtocolEvidence)

			// Decider resolves with reject/breach.
			resolveProtocol(t, p, f, resolutionOutcome)

			// Returning only SuccessArtifacts ("output") without FailureArtifacts ("partial") fails.
			v := p.View()
			wrongReturn := p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "return", "wrong-slot", v.Height+1)
			wrongReturn.Return = &ReturnManifest{
				ResolutionHash:  Hash(v.Resolution),
				ReviewsHash:     Hash(v.Reviews),
				Evidence:        append([]string(nil), v.Report.Evidence...),
				Resources:       v.Report.Resources,
				Uncertainty:     "candidate rejected after witness dissent",
				SafeAssumptions: []string{"output not accepted"},
				Artifacts:       []ReturnArtifact{{ID: "output", Commitment: outputRef.Digest, ReuseRestrictions: "rejected"}},
				Disposition:     DispositionRetry,
			}
			rejectProtocolCommand(t, p, f.owner, wrongReturn, ErrProtocolEvidence)

			// Returning FailureArtifacts ("partial") succeeds even though "partial" was never in WorkReport.Manifest.Outputs.
			protocolApply(t, p, f.owner, "owner", "return", func(c *ProtocolCommand) {
				cur := p.View()
				c.Return = &ReturnManifest{
					ResolutionHash:  Hash(cur.Resolution),
					ReviewsHash:     Hash(cur.Reviews),
					Evidence:        append(append([]string(nil), cur.Report.Evidence...), partialRef.Digest),
					Resources:       cur.Report.Resources,
					Uncertainty:     "candidate rejected after witness dissent",
					SafeAssumptions: []string{"partial failure diagnostics only"},
					Artifacts:       []ReturnArtifact{{ID: "partial", Commitment: partialRef.Digest, ReuseRestrictions: "diagnostic only"}},
					Disposition:     DispositionRetry,
				}
			})

			finalView := p.View()
			verified, err := VerifyProtocolBundle(p.Bundle(), finalView.ID, finalView.Head)
			if err != nil {
				t.Fatalf("VerifyProtocolBundle(%s) failed: %v", resolutionOutcome, err)
			}
			if verified.Phase != "complete" || verified.Report.Outcome != WorkCompleted ||
				verified.Resolution.Outcome != resolutionOutcome || verified.Return.Disposition != DispositionRetry ||
				len(verified.Return.Artifacts) != 1 || verified.Return.Artifacts[0].ID != "partial" ||
				verified.Return.Artifacts[0].Commitment != partialRef.Digest {
				t.Fatalf("unexpected verified %s view: %+v", resolutionOutcome, verified)
			}
		})
	}
}
