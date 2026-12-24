package nex

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
	"github.com/WillBeebe/nexum/v3/nex/internal/reviewcore"
)

func TestFariWave5ValidationErrorAndFieldBounds(t *testing.T) {
	t.Parallel()

	// 1. validateAccordIDField: exact 128 vs 129, huge 5000-byte (zero truncation), invalid UTF-8 (>128 too), NUL, control, Unicode space.
	s128 := strings.Repeat("a", 128)
	s129 := strings.Repeat("a", 129)
	s5000 := strings.Repeat("b", 5000)
	if err := validateAccordIDField(ErrProtocolV3Spec, "id", s128, "h"); err != nil {
		t.Fatalf("validateAccordIDField(128): unexpected err=%v", err)
	}
	if err := validateAccordIDField(ErrProtocolV3Spec, "id", "café-日本語", "h"); err != nil {
		t.Fatalf("validateAccordIDField(utf8): unexpected err=%v", err)
	}
	for _, tc := range []struct {
		name       string
		val        string
		wantReason string
		wantActual int64
		wantLimit  int64
	}{
		{"empty", "", "must not be empty", 0, 0},
		{"over_128", s129, "exceeds max identifier byte length", 129, 128},
		{"over_5000", s5000, "exceeds max identifier byte length", 5000, 128},
		{"bad_utf8_short", "\xff", "must be valid UTF-8", 0, 0},
		{"bad_utf8_long", s129 + "\xff", "must be valid UTF-8", 0, 0},
		{"nul", "a\x00b", "must not contain NUL or control characters", 0, 0},
		{"ctrl", "a\x1fb", "must not contain NUL or control characters", 0, 0},
		{"ascii_space", "a b", "must not contain whitespace", 0, 0},
		{"unicode_space", "a\u2003b", "must not contain whitespace", 0, 0},
	} {
		err := validateAccordIDField(ErrProtocolV3Spec, "id", tc.val, "hint")
		var ve *ValidationError
		if !errors.As(err, &ve) || !errors.Is(err, ErrProtocolV3Spec) {
			t.Fatalf("validateAccordIDField(%s): got %v, want *ValidationError wrapping ErrProtocolV3Spec", tc.name, err)
		}
		if ve.Reason != tc.wantReason || ve.Actual != tc.wantActual || ve.Limit != tc.wantLimit {
			t.Fatalf("validateAccordIDField(%s): got reason=%q actual=%d limit=%d, want %q %d %d", tc.name, ve.Reason, ve.Actual, ve.Limit, tc.wantReason, tc.wantActual, tc.wantLimit)
		}
	}

	// 2. validateAccordTextField: exact 4096 vs 4097, 10000-byte, leading/trailing Unicode whitespace, control char.
	t4096 := strings.Repeat("x", 4096)
	t4097 := strings.Repeat("x", 4097)
	if err := validateAccordTextField(ErrAccordSpec, "purpose", t4096, "h"); err != nil {
		t.Fatalf("validateAccordTextField(4096): %v", err)
	}
	if err := validateAccordTextField(ErrAccordSpec, "purpose", t4097, "h"); err == nil {
		t.Fatal("validateAccordTextField(4097) should fail")
	} else {
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Actual != 4097 || ve.Limit != 4096 {
			t.Fatalf("validateAccordTextField(4097): unexpected ve=%+v", ve)
		}
	}
	if err := validateAccordTextField(ErrAccordSpec, "purpose", "\u3000hello", "h"); err == nil {
		t.Fatal("validateAccordTextField(leading unicode space) should fail")
	}
	if err := validateAccordTextField(ErrAccordSpec, "purpose", "hello\u00a0", "h"); err == nil {
		t.Fatal("validateAccordTextField(trailing unicode space) should fail")
	}

	// 3. validateUTF8TextField, validateModelFamilyField, validateScoreField, validatePositiveTimestamp.
	if err := validateUTF8TextField(ErrProtocolV3Review, "assessment", "line1\n\tline2", false, 4096, "empty", "long"); err != nil {
		t.Fatalf("validateUTF8TextField(newline/tab): %v", err)
	}
	if err := validateUTF8TextField(ErrProtocolV3Review, "assessment", "bad\x00nul", false, 4096, "empty", "long"); err == nil {
		t.Fatal("validateUTF8TextField(NUL) should fail")
	}
	if err := validateModelFamilyField(ErrProtocolV3Review, "model_family", s128); err != nil {
		t.Fatalf("validateModelFamilyField(128): %v", err)
	}
	if err := validateModelFamilyField(ErrProtocolV3Review, "model_family", s129); err == nil {
		t.Fatal("validateModelFamilyField(129) should fail")
	}
	for _, s := range []float64{0.0, 0.5, 1.0} {
		if err := validateScoreField(ErrProtocolV3Review, "score", s); err != nil {
			t.Fatalf("validateScoreField(%v): %v", s, err)
		}
	}
	for _, s := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.0001, 1.0001} {
		if err := validateScoreField(ErrProtocolV3Review, "score", s); err == nil {
			t.Fatalf("validateScoreField(%v) should fail", s)
		}
	}
	if err := validatePositiveTimestamp(ErrProtocolV3Spec, "ts", 1); err != nil {
		t.Fatalf("validatePositiveTimestamp(1): %v", err)
	}
	for _, bad := range []int64{0, -1, math.MinInt64} {
		if err := validatePositiveTimestamp(ErrProtocolV3Spec, "ts", bad); err == nil {
			t.Fatalf("validatePositiveTimestamp(%d) should fail", bad)
		}
	}

	// 4. validateUniqueHashSlice including >256 chunked path (zero artificial 256 cap).
	hashes260 := make([]string, 260)
	for i := range hashes260 {
		hashes260[i] = Hash(fmt.Sprintf("actor-%04d", i))
	}
	if err := validateUniqueHashSlice(ErrProtocolV3Spec, "actors", hashes260, 300); err != nil {
		t.Fatalf("validateUniqueHashSlice(260 unique, max=300): %v", err)
	}
	dup260 := append([]string(nil), hashes260...)
	dup260[259] = hashes260[0]
	if err := validateUniqueHashSlice(ErrProtocolV3Spec, "actors", dup260, 300); err == nil {
		t.Fatal("validateUniqueHashSlice(dup across chunk boundary) should fail")
	}
	if err := validateUniqueHashSlice(ErrProtocolV3Spec, "actors", hashes260[:5], 4); err == nil {
		t.Fatal("validateUniqueHashSlice(over max) should fail")
	}
	if err := validateUniqueHashSlice(ErrProtocolV3Spec, "actors", []string{strings.Repeat("z", 200)}, 10); err == nil {
		t.Fatal("validateUniqueHashSlice(oversize bad hex) should fail cleanly")
	}
}

func TestFariWave5ProtocolDomainAndRequiredMethod(t *testing.T) {
	t.Parallel()

	// Attestation boundaries: 128 ok, 129 rejected, 0x1F / 0x7F rejected.
	if !validAttestationField(strings.Repeat("a", 128)) {
		t.Fatal("validAttestationField(128) = false, want true")
	}
	if validAttestationField(strings.Repeat("a", 129)) {
		t.Fatal("validAttestationField(129) = true, want false")
	}
	if validAttestationField("ok\x1f") || validAttestationField("ok\x7f") || validAttestationField("\xff") {
		t.Fatal("validAttestationField accepted control/DEL/invalid UTF-8")
	}

	// ArtifactRef size boundary: MaxInt64-1 ok, MaxInt64 rejected.
	h := Hash("payload")
	if err := (ArtifactRef{Digest: h, Size: math.MaxInt64 - 1, MediaType: "text/plain"}).Validate(); err != nil {
		t.Fatalf("ArtifactRef(MaxInt64-1): %v", err)
	}
	if err := (ArtifactRef{Digest: h, Size: math.MaxInt64, MediaType: "text/plain"}).Validate(); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("ArtifactRef(MaxInt64): got %v, want ErrProtocolEvidence", err)
	}

	// EvidenceManifest 64 vs 65 claims/outputs boundary.
	claims64 := make([]string, 64)
	for i := range claims64 {
		claims64[i] = Hash(fmt.Sprintf("c-%d", i))
	}
	if err := (EvidenceManifest{MethodHash: h, Claims: claims64}).Validate(); err != nil {
		t.Fatalf("EvidenceManifest(64 claims): %v", err)
	}
	claims65 := append(append([]string(nil), claims64...), Hash("c-64"))
	if err := (EvidenceManifest{MethodHash: h, Claims: claims65}).Validate(); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("EvidenceManifest(65 claims): got %v, want ErrProtocolEvidence", err)
	}

	// Required method binding checks.
	res, err := nexw5.TryVerifyRequiredMethodBinding(nexw5.RequiredMethodReq{
		Outcome: "accepted", AcceptanceMatches: true, Slot: "proof",
		TaskOutputs: []string{"proof"}, HasManifest: true, ManifestMethodMatches: true,
		ManifestOutputs: []nexw5.NamedDigestPair{{Name: "other", Digest: h}, {Name: "proof", Digest: h}},
		ResultArtifacts: []nexw5.NamedDigestPair{{Name: "proof", Digest: h}},
	})
	if err != nil || !res.Ok || res.MatchedOutputIndex != 1 {
		t.Fatalf("TryVerifyRequiredMethodBinding(valid): res=%+v err=%v", res, err)
	}
	badRes, err := nexw5.TryVerifyRequiredMethodBinding(nexw5.RequiredMethodReq{
		Outcome: "rejected", AcceptanceMatches: true, Slot: "proof",
	})
	if err != nil || badRes.Ok || badRes.Code != 1 {
		t.Fatalf("TryVerifyRequiredMethodBinding(rejected): res=%+v err=%v", badRes, err)
	}
}

func TestFariWave5AccordEvidenceBindingContractAndSlices(t *testing.T) {
	t.Parallel()

	// Evidence attestation V3 preparation: SoD mismatch, authority mismatch, exclusive bodies.
	res, err := nexw5.TryPrepareV3EvidenceAttestation(nexw5.EvidenceAttestV3Req{
		ProtocolGeneration: 3, GateIdNonempty: true, EvidenceIdMatches: true, Height: 5,
		AttesterHexOk: true, RequiredAttesterEmpty: false, RequiredAttesterMatches: false,
		SlotKind: "task_handoff_v3", HasHandoffV3: true,
	})
	if err != nil || res.Ok || res.Code != 3 {
		t.Fatalf("TryPrepareV3EvidenceAttestation(wrong attester): res=%+v err=%v", res, err)
	}
	res, err = nexw5.TryPrepareV3EvidenceAttestation(nexw5.EvidenceAttestV3Req{
		ProtocolGeneration: 3, GateIdNonempty: true, EvidenceIdMatches: true, Height: 5,
		AttesterHexOk: true, RequiredAttesterEmpty: true,
		SlotSodPolicyEmpty: false, CtxSodPolicyEmpty: false, SodPoliciesEqual: false,
		SlotKind: "task_handoff_v3", HasHandoffV3: true,
	})
	if err != nil || res.Ok || res.Code != 4 {
		t.Fatalf("TryPrepareV3EvidenceAttestation(sod mismatch): res=%+v err=%v", res, err)
	}
	res, err = nexw5.TryPrepareV3EvidenceAttestation(nexw5.EvidenceAttestV3Req{
		ProtocolGeneration: 3, GateIdNonempty: true, EvidenceIdMatches: true, Height: 5,
		AttesterHexOk: true, RequiredAttesterEmpty: true,
		SlotSodPolicyEmpty: true, CtxSodPolicyEmpty: true,
		SlotKind: "protocol_v3_bundle", HasHandoffV3: true, HasProtocolV3: true,
	})
	if err != nil || res.Ok || res.Code != 6 {
		t.Fatalf("TryPrepareV3EvidenceAttestation(both bodies): res=%+v err=%v", res, err)
	}

	// OptionBinding V3-only retired V2 rejection & oversize kind.
	if err := validateOptionBindingV3Only(OptionBinding{Kind: BindingKind("protocol_spec")}); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("validateOptionBindingV3Only(protocol_spec) = %v, want ErrAccordBinding", err)
	}
	if err := validateOptionBindingV3Only(OptionBinding{Kind: BindingKind(strings.Repeat("x", 100))}); !errors.Is(err, ErrAccordSpec) {
		t.Fatalf("validateOptionBindingV3Only(oversize kind) = %v, want ErrAccordSpec", err)
	}

	// slicesIntersect: fast Fari path + >64 fallback + >128-byte element fallback.
	if !slicesIntersect([]string{"a", "b"}, []string{"c", "b"}) || slicesIntersect([]string{"a"}, []string{"b"}) {
		t.Fatal("slicesIntersect basic mismatch")
	}
	longItem := strings.Repeat("r", 200)
	if !slicesIntersect([]string{longItem}, []string{"x", longItem}) {
		t.Fatal("slicesIntersect >128-byte item fallback failed")
	}

	// Contract apply time-window exact boundary tests (now == created ok, now == deadline rejected, expire at deadline ok).
	atCreated, err := nexw5.TryEvalContractApply(nexw5.ContractApplyReq{
		HasAgreement: true, TermsMatch: true, HeadMatch: true, Action: "lock", Status: "open",
		NowSec: 100, NowNsec: 5, CreatedSec: 100, CreatedNsec: 5, DeadlineSec: 200, DeadlineNsec: 0,
	})
	if err != nil || !atCreated.Ok || atCreated.OpCode != 2 {
		t.Fatalf("TryEvalContractApply(at created): res=%+v err=%v", atCreated, err)
	}
	beforeCreated, err := nexw5.TryEvalContractApply(nexw5.ContractApplyReq{
		HasAgreement: true, TermsMatch: true, HeadMatch: true, Action: "lock", Status: "open",
		NowSec: 100, NowNsec: 4, CreatedSec: 100, CreatedNsec: 5, DeadlineSec: 200, DeadlineNsec: 0,
	})
	if err != nil || beforeCreated.Ok || beforeCreated.ErrCode != 2 {
		t.Fatalf("TryEvalContractApply(before created): res=%+v err=%v", beforeCreated, err)
	}
	atDeadline, err := nexw5.TryEvalContractApply(nexw5.ContractApplyReq{
		HasAgreement: true, TermsMatch: true, HeadMatch: true, Action: "agree", Status: "locked",
		NowSec: 200, NowNsec: 0, CreatedSec: 100, CreatedNsec: 0, DeadlineSec: 200, DeadlineNsec: 0,
	})
	if err != nil || atDeadline.Ok || atDeadline.ErrCode != 2 {
		t.Fatalf("TryEvalContractApply(agree at deadline): res=%+v err=%v", atDeadline, err)
	}
	expireAtDeadline, err := nexw5.TryEvalContractApply(nexw5.ContractApplyReq{
		HasAgreement: true, TermsMatch: true, HeadMatch: true, Action: "expire", Status: "locked", Agreed: true,
		NowSec: 200, NowNsec: 0, CreatedSec: 100, CreatedNsec: 0, DeadlineSec: 200, DeadlineNsec: 0,
	})
	if err != nil || !expireAtDeadline.Ok || expireAtDeadline.OpCode != 1 || !expireAtDeadline.RecordConsent {
		t.Fatalf("TryEvalContractApply(expire at deadline): res=%+v err=%v", expireAtDeadline, err)
	}
}

func TestFariWave5AppealAuthorityClusterAndWireV3(t *testing.T) {
	t.Parallel()

	// AppealRationaleHash exact 4096 vs 4097 and whitespace-only Unicode.
	if AppealRationaleHash(strings.Repeat("r", 4096)) == "" {
		t.Fatal("AppealRationaleHash(4096) returned empty")
	}
	if AppealRationaleHash(strings.Repeat("r", 4097)) != "" {
		t.Fatal("AppealRationaleHash(4097) should return empty")
	}
	if AppealRationaleHash(" \t\n\u2003\u3000 ") != "" || AppealRationaleHash("\xff") != "" {
		t.Fatal("AppealRationaleHash(blank/invalid UTF-8) should return empty")
	}

	// Appeal ballot verification: duplicate voter, abstain rule, extra rationales, dissent marking.
	hA, hB := Hash("voter-a"), Hash("voter-b")
	vRes, err := nexw5.TryVerifyAppealBallots(nexw5.AppealVerifyReq{
		AccordIdMatches: true, SpecDigestMatches: true, HeadMatches: true, HasOutcome: true,
		Phase: "decided", WinningOptionId: AppealReject, RationalesLen: 2,
		Ballots: []nexw5.AppealBallotEntry{
			{VoterId: hA, ChoicesLen: 1, OptionId: AppealReject, Position: string(BallotApprove), RationaleHashMatches: true},
			{VoterId: hB, ChoicesLen: 1, OptionId: AppealUphold, Position: string(BallotApprove), RationaleHashMatches: true},
		},
	})
	if err != nil || !vRes.Ok || len(vRes.IsDissent) != 2 || vRes.IsDissent[0] || !vRes.IsDissent[1] {
		t.Fatalf("TryVerifyAppealBallots(valid w/ dissent): res=%+v err=%v", vRes, err)
	}
	dupV, err := nexw5.TryVerifyAppealBallots(nexw5.AppealVerifyReq{
		AccordIdMatches: true, SpecDigestMatches: true, HeadMatches: true, HasOutcome: true,
		Phase: "decided", WinningOptionId: AppealReject, RationalesLen: 1,
		Ballots: []nexw5.AppealBallotEntry{
			{VoterId: hA, ChoicesLen: 1, OptionId: AppealReject, Position: string(BallotApprove), RationaleHashMatches: true},
			{VoterId: hA, ChoicesLen: 1, OptionId: AppealUphold, Position: string(BallotAbstain), RationaleHashMatches: true},
		},
	})
	if err != nil || dupV.Ok || dupV.Code != 4 {
		t.Fatalf("TryVerifyAppealBallots(dup voter): res=%+v err=%v", dupV, err)
	}

	// Authority cluster canonicalizeCheckpointPayload (1024 vs 1025) & ComputeCumulativeStateRoot (>1024 entries).
	entries1024 := make([]StateRootEntry, 1024)
	for i := range entries1024 {
		entries1024[i] = StateRootEntry{Domain: CheckpointGoal, ObjectID: Hash(fmt.Sprintf("obj-%04d", 1023-i)), Head: Hash(fmt.Sprintf("head-%04d", i))}
	}
	canon, err := canonicalizeCheckpointPayload(CheckpointPayload{Domain: CheckpointGoal, Entries: entries1024})
	if err != nil || len(canon.Entries) != 1024 || !stateRootEntriesStrictlySorted(canon.Entries) {
		t.Fatalf("canonicalizeCheckpointPayload(1024): err=%v len=%d", err, len(canon.Entries))
	}
	entries1025 := append(append([]StateRootEntry(nil), entries1024...), StateRootEntry{Domain: CheckpointGoal, ObjectID: Hash("obj-extra"), Head: Hash("h-extra")})
	if _, err := canonicalizeCheckpointPayload(CheckpointPayload{Domain: CheckpointGoal, Entries: entries1025}); !errors.Is(err, ErrInvalidCheckpointPayload) {
		t.Fatalf("canonicalizeCheckpointPayload(1025): got %v, want ErrInvalidCheckpointPayload", err)
	}
	// ComputeCumulativeStateRoot must still work above 1024 entries (no new cap!).
	if root, err := ComputeCumulativeStateRoot(entries1025); err != nil || !validStateRootHex(root) {
		t.Fatalf("ComputeCumulativeStateRoot(1025): root=%q err=%v", root, err)
	}

	// Wire V3 header, StoreProfileMarker, and exact ±(2^53-1) integer safety bounds.
	if err := ValidateWireHeaderV3(2, WireSchemaV3, WireKindAccordPublicV3, WireKindAccordPublicV3); !errors.Is(err, ErrWireUnsupportedGeneration) {
		t.Fatalf("ValidateWireHeaderV3(gen=2) = %v", err)
	}
	if err := ValidateStoreProfileMarker(NewStoreProfileMarker(WireStoreKindAccordV3), WireStoreKindAccordV3); err != nil {
		t.Fatalf("ValidateStoreProfileMarker(valid): %v", err)
	}
	if err := ValidateStoreProfileMarker(NewStoreProfileMarker(WireStoreKindAccordV3), WireStoreKindProtocolV3); !errors.Is(err, ErrStoreProfileMismatch) {
		t.Fatalf("ValidateStoreProfileMarker(wrong kind) = %v", err)
	}
	for _, tc := range []struct {
		n    int64
		want bool
	}{
		{MaxSafeJSONInt, true},
		{MinSafeJSONInt, true},
		{MaxSafeJSONInt + 1, false},
		{MinSafeJSONInt - 1, false},
	} {
		if ok, err := nexw5.TryValidateWireSafeInt64(tc.n); err != nil || ok != tc.want {
			t.Fatalf("TryValidateWireSafeInt64(%d) = (%v, %v), want %v", tc.n, ok, err, tc.want)
		}
	}
	if ok, err := nexw5.TryValidateWireSafeUint64(MaxSafeJSONUint); err != nil || !ok {
		t.Fatalf("TryValidateWireSafeUint64(max) = (%v, %v)", ok, err)
	}
	if ok, err := nexw5.TryValidateWireSafeUint64(MaxSafeJSONUint + 1); err != nil || ok {
		t.Fatalf("TryValidateWireSafeUint64(max+1) = (%v, %v)", ok, err)
	}
	if c, err := nexw5.TryValidateWireSafeFloat(false, false, true); err != nil || c != 2 {
		t.Fatalf("TryValidateWireSafeFloat(-0.0) = (%d, %v), want 2", c, err)
	}
}

// TestFariWave5ReviewcoreNewlineTabGuardrail verifies the v3.10.1 (5bcf81d)
// invariant on nex/internal/reviewcore/reviewcore.fari:391 remains intact.
func TestFariWave5ReviewcoreNewlineTabGuardrail(t *testing.T) {
	t.Parallel()
	hex64 := strings.Repeat("a", 64)
	mk := func(assessment string) reviewcore.ReviewSlotVerdictSpec {
		return reviewcore.ReviewSlotVerdictSpec{
			WireGeneration: 3, WireSchema: WireSchemaV3, WireProfile: "nexum/review-slot/v1", WireKind: "review_slot_verdict_v3",
			SubjectDigest: hex64, SlotId: "slot-1", AssignmentDigest: hex64, AssignmentEpoch: 1,
			ProtocolId: "proto-1", StageId: "stage-1", TargetDigest: hex64, ReviewerId: hex64,
			ModelFamily: "gemini", Severity: "advisory", Approve: true, Score: 0.9,
			Assessment: assessment, AssessmentDigest: hex64, ChallengeDigest: hex64,
		}
	}
	if res, err := reviewcore.TryValidateReviewSlotVerdictShape(mk("line1\n\tline2")); err != nil || !res.Ok {
		t.Fatalf("reviewcore must allow newline/tab in assessment: res=%+v err=%v", res, err)
	}
	if res, err := reviewcore.TryValidateReviewSlotVerdictShape(mk("bad\x00nul")); err != nil || res.Ok {
		t.Fatalf("reviewcore must reject NUL in assessment: res=%+v err=%v", res, err)
	}
}

// TestFariWave5LargeFieldBoundsNo65536Cliff verifies that validateAccordIDField,
// validateAccordTextField, validateUTF8TextField, and validateModelFamilyField
// report exact Actual/Limit bounds above 65536 bytes without false UTF-8/control
// errors, and that validateUTF8TextField accepts valid UTF-8 text > 65536 bytes
// whenever maxBytes permits.
func TestFariWave5LargeFieldBoundsNo65536Cliff(t *testing.T) {
	t.Parallel()
	s65536 := strings.Repeat("a", 65536)
	s65537 := strings.Repeat("a", 65537)

	assertBound := func(name string, err error, sentinel error, wantReason string, wantActual, wantLimit int64) {
		t.Helper()
		var ve *ValidationError
		if !errors.As(err, &ve) || !errors.Is(err, sentinel) {
			t.Fatalf("%s: got %v, want *ValidationError wrapping %v", name, err, sentinel)
		}
		if ve.Reason != wantReason || ve.Actual != wantActual || ve.Limit != wantLimit {
			t.Fatalf("%s: got reason=%q actual=%d limit=%d, want %q %d %d",
				name, ve.Reason, ve.Actual, ve.Limit, wantReason, wantActual, wantLimit)
		}
	}

	assertBound("accordID(65537)", validateAccordIDField(ErrProtocolV3Spec, "id", s65537, "h"),
		ErrProtocolV3Spec, "exceeds max identifier byte length", 65537, 128)

	assertBound("accordText(65536)", validateAccordTextField(ErrAccordSpec, "purpose", s65536, "h"),
		ErrAccordSpec, "exceeds max byte length", 65536, 4096)
	assertBound("accordText(65537)", validateAccordTextField(ErrAccordSpec, "purpose", s65537, "h"),
		ErrAccordSpec, "exceeds max byte length", 65537, 4096)
	for _, bad := range []string{s65537 + "\x00", s65537 + "\u0085", s65537 + "\xff"} {
		assertBound("accordText(bad>65536)", validateAccordTextField(ErrAccordSpec, "purpose", bad, "h"),
			ErrAccordSpec, "must be valid UTF-8 without NUL or control characters", 0, 0)
	}

	assertBound("utf8Text(65536,max=4096)", validateUTF8TextField(ErrProtocolV3Review, "assessment", s65536, false, 4096, "empty", "over"),
		ErrProtocolV3Review, "exceeds max byte length", 65536, 4096)
	assertBound("utf8Text(65537,max=4096)", validateUTF8TextField(ErrProtocolV3Review, "assessment", s65537, false, 4096, "empty", "over"),
		ErrProtocolV3Review, "exceeds max byte length", 65537, 4096)
	if err := validateUTF8TextField(ErrProtocolV3Review, "assessment", s65536, false, 65536, "empty", "over"); err != nil {
		t.Fatalf("utf8Text(65536,max=65536): unexpected err=%v", err)
	}
	if err := validateUTF8TextField(ErrProtocolV3Review, "assessment", s65537, false, 70000, "empty", "over"); err != nil {
		t.Fatalf("utf8Text(65537,max=70000): unexpected err=%v", err)
	}
	if err := validateUTF8TextField(ErrProtocolV3Review, "assessment", s65537+"\n\t", false, 70000, "empty", "over"); err != nil {
		t.Fatalf("utf8Text(65537+nl/tab,max=70000): unexpected err=%v", err)
	}
	for _, bad := range []string{s65537 + "\x00", s65537 + "\xff"} {
		assertBound("utf8Text(bad>65536)", validateUTF8TextField(ErrProtocolV3Review, "assessment", bad, false, 70000, "empty", "over"),
			ErrProtocolV3Review, "must be valid UTF-8 without NUL bytes", 0, 0)
	}

	assertBound("modelFamily(65536)", validateModelFamilyField(ErrProtocolV3Review, "model_family", s65536),
		ErrProtocolV3Review, "exceeds max byte length", 65536, 128)
	assertBound("modelFamily(65537)", validateModelFamilyField(ErrProtocolV3Review, "model_family", s65537),
		ErrProtocolV3Review, "exceeds max byte length", 65537, 128)
	for _, bad := range []string{s65537 + "\x1f", s65537 + "\u0085", s65537 + "\xff"} {
		assertBound("modelFamily(bad>65536)", validateModelFamilyField(ErrProtocolV3Review, "model_family", bad),
			ErrProtocolV3Review, "must be valid UTF-8 without NUL or control characters", 0, 0)
	}
}

// TestFariWave5AppealExtraRationaleErrorMapping verifies that extra rationales
// beyond panel length return ErrAppealRationale after case/handoff/accord
// verification instead of prematurely returning ErrAppealProof or masking
// case/handoff/stale errors.
func TestFariWave5AppealExtraRationaleErrorMapping(t *testing.T) {
	t.Parallel()
	fx := govV3BuildNativeTaskFixture(t, "appeal-extra-rat", TaskAccepted, false, false)
	handoff := fx.handoffV3
	c, voters, resolver := newAppealTestCase(t, handoff, 3)
	accord := newAttestedAppeal(t, c, handoff, resolver)

	rationales := make(map[string]string, 4)
	for i, opt := range []string{AppealRemand, AppealRemand, AppealUphold} {
		rat := fmt.Sprintf("panel rationale %d", i)
		appendAppealTestVote(t, accord, voters[i], opt, BallotApprove, rat, int64(i+2))
		rationales[c.Panel[i].Identity.ID()] = rat
	}
	head := closeAppealTestAccord(t, accord, resolver, false)

	// Baseline valid proof verifies.
	baseProof := AppealProof{Accord: accord.Bundle(), Rationales: rationales}
	if _, err := VerifyAppeal(c, baseProof, head); err != nil {
		t.Fatalf("baseline VerifyAppeal failed: %v", err)
	}

	// Extra bogus rationale makes len(Rationales)==4 > len(c.Panel)==3 -> must return ErrAppealRationale.
	extraRats := maps.Clone(rationales)
	extraRats["extra"] = "x"
	extraProof := AppealProof{Accord: accord.Bundle(), Rationales: extraRats}
	if _, err := VerifyAppeal(c, extraProof, head); !errors.Is(err, ErrAppealRationale) {
		t.Fatalf("VerifyAppeal(extra rationale > panel len) = %v, want ErrAppealRationale", err)
	}

	// Extra rationales must not mask bad case, bad handoff, or stale head errors.
	badCase := c
	badCase.Dispute = ""
	if _, err := VerifyAppeal(badCase, extraProof, head); !errors.Is(err, ErrAppealCase) {
		t.Fatalf("VerifyAppeal(bad case + extra rationale) = %v, want ErrAppealCase", err)
	}
	if _, err := VerifyAppeal(c, extraProof, Hash("other-head")); !errors.Is(err, ErrAccordStale) {
		t.Fatalf("VerifyAppeal(stale head + extra rationale) = %v, want ErrAccordStale", err)
	}
	tamperedProof := extraProof
	tamperedBundle := accord.Bundle()
	tamperedBundle.Attests = slices.Clone(tamperedBundle.Attests)
	tamperedHandoff := *tamperedBundle.Attests[0].Payload.HandoffV3
	tamperedHandoff.Terminal.Signature = slices.Clone(tamperedHandoff.Terminal.Signature)
	tamperedHandoff.Terminal.Signature[0] ^= 1
	tamperedBundle.Attests[0].Payload.HandoffV3 = &tamperedHandoff
	tamperedProof.Accord = tamperedBundle
	if _, err := VerifyAppeal(c, tamperedProof, head); !errors.Is(err, ErrTaskHandoffV3) {
		t.Fatalf("VerifyAppeal(tampered handoff + extra rationale) = %v, want ErrTaskHandoffV3", err)
	}

	// Missing attestation or nil HandoffV3 still fails closed with ErrAppealProof.
	noAttest := baseProof
	noAttest.Accord.Attests = nil
	if _, err := VerifyAppeal(c, noAttest, head); !errors.Is(err, ErrAppealProof) {
		t.Fatalf("VerifyAppeal(no attests) = %v, want ErrAppealProof", err)
	}
}
