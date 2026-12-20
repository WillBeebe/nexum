package nex

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

func TestProtocolDomainArtifactRefValidateAndVerify(t *testing.T) {
	t.Parallel()
	const payload = "nexum v3 verified artifact bytes"
	ref := testArtifactRef(payload)
	if err := ref.Validate(); err != nil {
		t.Fatalf("valid ArtifactRef rejected: %v", err)
	}
	if err := ref.Verify(strings.NewReader(payload)); err != nil {
		t.Fatalf("valid ArtifactRef.Verify rejected: %v", err)
	}

	// Short, trailing, and mutated payloads must fail closed.
	if err := ref.Verify(strings.NewReader(payload[:len(payload)-1])); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("short payload got %v, want ErrProtocolEvidence", err)
	}
	if err := ref.Verify(strings.NewReader(payload + "!")); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("trailing payload got %v, want ErrProtocolEvidence", err)
	}
	mut := []byte(payload)
	mut[0] ^= 0x01
	if err := ref.Verify(bytes.NewReader(mut)); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("corrupted digest got %v, want ErrProtocolEvidence", err)
	}

	badRefs := []struct {
		name string
		ref  ArtifactRef
	}{
		{"uppercase_digest", ArtifactRef{Digest: strings.ToUpper(ref.Digest), Size: ref.Size, MediaType: ref.MediaType}},
		{"short_digest", ArtifactRef{Digest: "deadbeef", Size: ref.Size, MediaType: ref.MediaType}},
		{"oversize", ArtifactRef{Digest: ref.Digest, Size: math.MaxInt64, MediaType: ref.MediaType}},
		{"invalid_mime", ArtifactRef{Digest: ref.Digest, Size: ref.Size, MediaType: "not-a-mime-type"}},
		{"empty_mime", ArtifactRef{Digest: ref.Digest, Size: ref.Size, MediaType: ""}},
		{"long_mime", ArtifactRef{Digest: ref.Digest, Size: ref.Size, MediaType: "text/" + strings.Repeat("a", 256)}},
	}
	for _, tc := range badRefs {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.ref.Validate(); !errors.Is(err, ErrProtocolEvidence) {
				t.Fatalf("ArtifactRef(%s).Validate = %v, want ErrProtocolEvidence", tc.name, err)
			}
			if err := tc.ref.Verify(strings.NewReader(payload)); !errors.Is(err, ErrProtocolEvidence) {
				t.Fatalf("ArtifactRef(%s).Verify = %v, want ErrProtocolEvidence", tc.name, err)
			}
		})
	}
}

func TestProtocolDomainEvidenceManifestAndAttestation(t *testing.T) {
	t.Parallel()
	refA := testArtifactRef("slot-a")
	refB := testArtifactRef("slot-b")
	valid := EvidenceManifest{
		MethodHash: Hash("method:v3"),
		Claims:     []string{Hash("claim:1"), Hash("claim:2")},
		Inputs:     []NamedArtifact{{Name: "in", Ref: refA}},
		Outputs:    []NamedArtifact{{Name: "out", Ref: refB}},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid EvidenceManifest rejected: %v", err)
	}

	badManifests := []struct {
		name string
		m    EvidenceManifest
	}{
		{"bad_method_hash", EvidenceManifest{MethodHash: "not-hex"}},
		{"dup_claim", EvidenceManifest{MethodHash: Hash("m"), Claims: []string{Hash("c"), Hash("c")}}},
		{"bad_claim", EvidenceManifest{MethodHash: Hash("m"), Claims: []string{"bad"}}},
		{"dup_input_name", EvidenceManifest{MethodHash: Hash("m"), Inputs: []NamedArtifact{{Name: "in", Ref: refA}, {Name: "in", Ref: refB}}}},
		{"empty_output_name", EvidenceManifest{MethodHash: Hash("m"), Outputs: []NamedArtifact{{Name: "", Ref: refA}}}},
		{"bad_output_ref", EvidenceManifest{MethodHash: Hash("m"), Outputs: []NamedArtifact{{Name: "out", Ref: ArtifactRef{Digest: "bad", MediaType: "text/plain"}}}}},
	}
	for _, tc := range badManifests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Validate(); !errors.Is(err, ErrProtocolEvidence) {
				t.Fatalf("EvidenceManifest(%s).Validate = %v, want ErrProtocolEvidence", tc.name, err)
			}
		})
	}

	if err := validateExecutionAttestation(nil); err != nil {
		t.Fatalf("nil attestation should be allowed: %v", err)
	}
	if err := validateExecutionAttestation(&ExecutionAttestation{
		ProviderFamily: "google",
		ModelID:        "gemini-pro",
		CostTier:       "standard",
		EscalationRung: 1,
		MetadataHash:   Hash("meta:ok"),
	}); err != nil {
		t.Fatalf("valid attestation rejected: %v", err)
	}
	for _, bad := range []*ExecutionAttestation{
		{ProviderFamily: "bad\x00family"},
		{ModelID: strings.Repeat("m", 129)},
		{CostTier: "bad\x7ftier"},
		{MetadataHash: "not-a-sha256"},
	} {
		if err := validateExecutionAttestation(bad); !errors.Is(err, ErrProtocolEvidence) {
			t.Fatalf("bad attestation %+v got %v, want ErrProtocolEvidence", bad, err)
		}
	}

	for _, okDisp := range []string{DispositionContinue, DispositionRetry, DispositionRenegotiate, DispositionRefuse} {
		if !allowedProtocolDisposition(okDisp) {
			t.Fatalf("expected protocol disposition %q to be allowed", okDisp)
		}
	}
	for _, nonProtoDisp := range []string{DispositionHold, DispositionRemediate, "", "unknown"} {
		if allowedProtocolDisposition(nonProtoDisp) {
			t.Fatalf("expected non-protocol disposition %q to be rejected", nonProtoDisp)
		}
	}
}

func TestRetiredV2ModesBindingsAndWirePayloadsFailClosed(t *testing.T) {
	t.Parallel()

	// 1. Retired V2 sealed_paillier ballot privacy fails closed.
	if _, err := NormalizeV3BallotPrivacy(BallotPrivacy("sealed_paillier"), BallotPrivacyPublic); !errors.Is(err, ErrGovernanceRetiredPrivacy) {
		t.Fatalf("NormalizeV3BallotPrivacy(sealed_paillier) = %v, want ErrGovernanceRetiredPrivacy", err)
	}
	if _, err := NormalizeV3BallotPrivacy(BallotPrivacy(""), BallotPrivacy("")); !errors.Is(err, ErrGovernancePolicy) {
		t.Fatalf("NormalizeV3BallotPrivacy(empty) = %v, want ErrGovernancePolicy", err)
	}

	// 2. Retired V2 option binding kinds fail closed.
	for _, retiredKind := range []BindingKind{BindingKind("protocol_spec"), BindingKind("protocol_v2"), BindingKind("")} {
		err := validateOptionBindingV3Only(OptionBinding{Kind: retiredKind, ActionHash: Hash("act")})
		if err == nil {
			t.Fatalf("validateOptionBindingV3Only(%q) unexpectedly succeeded", retiredKind)
		}
	}

	// 3. Retired V2 evidence slot kinds fail closed on native V3 PublicAccordV3Spec.
	w := newV3TestProtoWorld(t)
	for _, retiredEv := range []EvidenceKind{EvidenceKind("task_handoff"), EvidenceKind("protocol_bundle"), EvidenceKind("protocol_v2")} {
		spec := PublicAccordV3Spec{
			WireGeneration:         WireGenerationV3,
			WireSchema:             WireSchemaV3,
			WireKind:               WireKindAccordPublicV3,
			AccordID:               "retired-ev-" + string(retiredEv),
			Nonce:                  "n1",
			Purpose:                "Reject retired V2 evidence kind",
			Scope:                  "test/v2-reject",
			PolicyHash:             Hash("policy"),
			Privacy:                BallotPrivacyPublic,
			Participants:           []Public{w.ownerPub, w.workerPub},
			ResolveAuthorities:     []string{w.ownerPub.ID()},
			Voters:                 []TwoPhaseVoter{{Actor: w.workerPub.ID(), Weight: 1}},
			Evidence:               []EvidenceSlot{{ID: "ev1", Kind: retiredEv, GoalID: Hash("g"), TaskID: Hash("t"), ExpectedAuthority: w.ownerPub.ID()}},
			GenesisOptions:         []AccordOption{{ID: "opt-a", Title: "A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("a")}}},
			MaxOptions:             1,
			BallotMode:             BallotSingleChoice,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			TieBreak:               TieBreakDeadlock,
			ResolveByAt:            100,
		}
		if _, err := NewPublicAccordV3(spec); err == nil {
			t.Fatalf("NewPublicAccordV3 accepted retired evidence kind %q", retiredEv)
		}
	}

	// 4. Retired V2 wire payloads fail closed under strict V3 decoders.
	v2WirePayloads := []struct {
		name string
		raw  string
	}{
		{"accord_v2_generation", `{"wire_generation":2,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3"}`},
		{"accord_v2_schema", `{"wire_generation":3,"wire_schema":"nexum.wire/v2","wire_kind":"accord_public_v3"}`},
		{"accord_v2_kind", `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_bundle"}`},
		{"accord_unknown_v2_field", `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","protocol_spec":{}}`},
		{"accord_zero_body", `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3"}`},
	}
	for _, tc := range v2WirePayloads {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeV3AccordExportBundleStrict([]byte(tc.raw)); err == nil {
				t.Fatalf("DecodeV3AccordExportBundleStrict(%s) unexpectedly succeeded", tc.name)
			}
		})
	}

	if _, err := DecodeProtocolSpecV3Strict([]byte(`{"version":2,"protocol_id":"p1"}`)); !errors.Is(err, ErrWireDecode) && !errors.Is(err, ErrWireUnsupportedGeneration) && !errors.Is(err, ErrWireUnknownField) {
		t.Fatalf("DecodeProtocolSpecV3Strict(v2) got %v, want wire error", err)
	}
	if _, err := VerifyV3AccordBundle(V3AccordExportBundle{
		WireGeneration: 2,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindAccordPublicV3,
	}, "", "", TrustedSoDContextV3{}); !errors.Is(err, ErrWireUnsupportedGeneration) {
		t.Fatalf("VerifyV3AccordBundle(gen=2) got %v, want ErrWireUnsupportedGeneration", err)
	}
}

func TestSealedTallyKeyPublicKeyMarksExposed(t *testing.T) {
	t.Parallel()
	k, err := NewSealedTallyKey(he.DefaultPaillierBits)
	if err != nil {
		t.Fatalf("NewSealedTallyKey: %v", err)
	}
	defer k.Wipe()
	if k.IsExposed() {
		t.Fatal("fresh SealedTallyKey must start unexposed")
	}
	if got := k.publicKeyBytes(); len(got) == 0 {
		t.Fatal("publicKeyBytes returned empty modulus")
	}
	if k.IsExposed() {
		t.Fatal("internal publicKeyBytes must not mark key exposed")
	}
	if got := k.PublicKey(); len(got) == 0 {
		t.Fatal("PublicKey returned empty modulus")
	}
	if !k.IsExposed() {
		t.Fatal("PublicKey must mark key exposed")
	}
	k.Wipe()
	if k.PublicKey() != nil || k.publicKeyBytes() != nil {
		t.Fatal("wiped SealedTallyKey must return nil public key bytes")
	}
}
