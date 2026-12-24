package nex

import (
	"errors"
	"math"
	"math/bits"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex/internal/accordcore"
	"github.com/WillBeebe/nexum/v3/nex/internal/coordcore"
	"github.com/WillBeebe/nexum/v3/nex/internal/reviewcore"
	"github.com/WillBeebe/nexum/v3/nex/internal/sodcore"
	"github.com/WillBeebe/nexum/v3/nex/internal/speccore"
	"github.com/WillBeebe/nexum/v3/nex/internal/streamcore"
)

// TestFariWave4Issue163DistinctItemSizeBounds verifies that string lists/sets
// sharing collection capacity but declaring distinct UTF-8 item bounds enforce
// exact independent item-size limits (item_size accepted vs item_size+1 rejected).
func TestFariWave4Issue163DistinctItemSizeBounds(t *testing.T) {
	s128 := strings.Repeat("a", 128)
	s129 := strings.Repeat("a", 129)
	s256 := strings.Repeat("b", 256)
	s257 := strings.Repeat("b", 257)
	s512 := strings.Repeat("c", 512)
	s513 := strings.Repeat("c", 513)

	// 1. coordcore: Seq<Utf8<0,128>,0,256> (parent_witnesses) vs Seq<Utf8<0,256>,0,256> (ArtifactSlots)
	//    and Seq<Utf8<0,512>,0,128> (PathPrefixes).
	lease := coordcore.TaskLeaseSpec{GoalId: "g1", TaskId: "t1", ProtocolId: "p1", WorkerId: "w1", RequestId: "r1"}
	if _, err := coordcore.TryDeriveParentLeaseRef(lease, []string{s128}); err != nil {
		t.Fatalf("coordcore TryDeriveParentLeaseRef(128): unexpected validator trap: %v", err)
	}
	if _, err := coordcore.TryDeriveParentLeaseRef(lease, []string{s129}); err == nil {
		t.Fatalf("coordcore TryDeriveParentLeaseRef(129): expected validator error >128")
	}
	term := coordcore.FinalizeTerminalSpec{
		TermGoalId: "g1", TermTaskId: "t1", TermWorkerId: "w1",
		ArtifactSlots: []string{s256},
	}
	if _, err := coordcore.TryValidateFinalizeTerminal(term, lease, "auth", []string{"out"}, nil, nil, nil, nil); err != nil {
		t.Fatalf("coordcore TryValidateFinalizeTerminal(ArtifactSlots=256): unexpected validator trap: %v", err)
	}
	term.ArtifactSlots = []string{s257}
	if _, err := coordcore.TryValidateFinalizeTerminal(term, lease, "auth", []string{"out"}, nil, nil, nil, nil); err == nil {
		t.Fatalf("coordcore TryValidateFinalizeTerminal(ArtifactSlots=257): expected validator error >256")
	}
	if _, err := coordcore.TryNarrowAttenuatedEnvelope(false, coordcore.AttenuatedEnvelopeSpec{}, []string{s512}, 100, 2); err != nil {
		t.Fatalf("coordcore TryNarrowAttenuatedEnvelope(prefix=512): unexpected validator trap: %v", err)
	}
	if _, err := coordcore.TryNarrowAttenuatedEnvelope(false, coordcore.AttenuatedEnvelopeSpec{}, []string{s513}, 100, 2); err == nil {
		t.Fatalf("coordcore TryNarrowAttenuatedEnvelope(prefix=513): expected validator error >512")
	}

	// 2. reviewcore: Seq<Utf8<0,128>,0,65> (selected_slot_ids) vs Seq<Utf8<0,256>,0,65> (MissingSlots).
	if res, err := reviewcore.TryCheckSettlementSlotOrderings([]string{s128}, []string{s128}); err != nil || !res.Ok {
		t.Fatalf("reviewcore TryCheckSettlementSlotOrderings(128): got res=%+v err=%v", res, err)
	}
	if _, err := reviewcore.TryCheckSettlementSlotOrderings([]string{s129}, []string{s128}); err == nil {
		t.Fatalf("reviewcore TryCheckSettlementSlotOrderings(129): expected validator error >128")
	}
	trSpec := reviewcore.TerminalResultSpec{MissingSlots: []string{s256}}
	if _, err := reviewcore.TryValidateTerminalResultShape(trSpec); err != nil {
		t.Fatalf("reviewcore TryValidateTerminalResultShape(MissingSlots=256): unexpected validator trap: %v", err)
	}
	trSpec.MissingSlots = []string{s257}
	if _, err := reviewcore.TryValidateTerminalResultShape(trSpec); err == nil {
		t.Fatalf("reviewcore TryValidateTerminalResultShape(MissingSlots=257): expected validator error >256")
	}

	// 3. accordcore: Seq<Utf8<0,128>,0,32> declared_options (128 accepted, 129 rejected).
	if _, err := accordcore.TryCheckSealedBallotChoices("single_choice", []string{s128}, nil, ""); err != nil {
		t.Fatalf("accordcore TryCheckSealedBallotChoices(128): unexpected validator trap: %v", err)
	}
	if _, err := accordcore.TryCheckSealedBallotChoices("single_choice", []string{s129}, nil, ""); err == nil {
		t.Fatalf("accordcore TryCheckSealedBallotChoices(129): expected validator error >128")
	}

	// 4. streamcore: Set<Utf8<0,128>,64> witness operators inside CustodyPolicyReq (128 accepted, 129 rejected).
	polReq := streamcore.CustodyPolicyReq{
		Namespace:                CustodyNamespaceRelease,
		MinWitnesses:             1,
		PinnedCount:              1,
		RequireDistinctOperators: true,
		Witnesses: []streamcore.PinnedWitnessEntry{{
			PubValid: true, KeyMatchesId: true, OperatorId: s128, OperatorIdStatus: 0, OperatorIdLen: 128,
		}},
		AllowedKindsCount: 1,
		MaxClaimAgeNs:     int64(DefaultCustodyClaimAge),
	}
	if res, err := streamcore.TryValidateCustodyPolicy(polReq); err != nil || !res.Ok {
		t.Fatalf("streamcore TryValidateCustodyPolicy(op=128): got res=%+v err=%v", res, err)
	}
	polReq.Witnesses[0].OperatorId = s129
	if _, err := streamcore.TryValidateCustodyPolicy(polReq); err == nil {
		t.Fatalf("streamcore TryValidateCustodyPolicy(op=129): expected validator error >128")
	}
}

// TestFariWave4FloatUTF8AndBoundaryCases tests NaN/Inf/-0.0 in reviewcore,
// UTF-8/non-ASCII/invalid-UTF-8/NUL/control bytes across coordcore/streamcore/sodcore,
// and exact cap/cap+1 boundaries across streamcore/speccore/accordcore/sodcore.
func TestFariWave4FloatUTF8AndBoundaryCases(t *testing.T) {
	// --- reviewcore: NaN, +Inf, -Inf, -0.0, <0, >1, valid 0.0 and 1.0 ---
	hex64 := strings.Repeat("a", 64)
	baseVerdict := func(score float64) reviewcore.ReviewSlotVerdictSpec {
		return reviewcore.ReviewSlotVerdictSpec{
			WireGeneration: 3, WireSchema: "nexum.wire/v3", WireProfile: "nexum/review-slot/v1", WireKind: "review_slot_verdict_v3",
			SubjectDigest: hex64, SlotId: "slot-1", AssignmentDigest: hex64, AssignmentEpoch: 1,
			ProtocolId: "proto-1", StageId: "stage-1", TargetDigest: hex64, ReviewerId: hex64,
			ModelFamily: "claude", Severity: "advisory", Approve: true,
			ScoreIsNan: math.IsNaN(score), ScoreIsInf: math.IsInf(score, 0),
			ScoreIsNegZero: score == 0 && math.Signbit(score), Score: score,
			Assessment: "café-日本語-ok", AssessmentDigest: hex64, ChallengeDigest: hex64,
		}
	}
	for _, tc := range []struct {
		name  string
		score float64
		want  bool
	}{
		{"zero", 0.0, true},
		{"half", 0.5, true},
		{"one", 1.0, true},
		{"neg_zero", math.Copysign(0, -1), false},
		{"nan", math.NaN(), false},
		{"pos_inf", math.Inf(1), false},
		{"neg_inf", math.Inf(-1), false},
		{"below_zero", -0.0001, false},
		{"above_one", 1.0001, false},
	} {
		v := baseVerdict(tc.score)
		// Fari rejects raw NaN/Inf at the Go float64 boundary if passed in Score; mirror the adapter's safe pass-through (0 when NaN/Inf flag set) AND verify raw NaN/Inf fails closed.
		if math.IsNaN(tc.score) || math.IsInf(tc.score, 0) {
			v.Score = 0
		}
		res, err := reviewcore.TryValidateReviewSlotVerdictShape(v)
		if err != nil {
			t.Fatalf("reviewcore score %s: unexpected validator err=%v", tc.name, err)
		}
		if res.Ok != tc.want {
			t.Fatalf("reviewcore score %s: got ok=%v (err=%+v), want %v", tc.name, res.Ok, res.Err, tc.want)
		}
	}
	// Raw NaN / Inf passed directly without clearing Score must fail closed via Fari float validation (never panic).
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		v := baseVerdict(0.5)
		v.Score = bad
		res, err := reviewcore.TryValidateReviewSlotVerdictShape(v)
		if err == nil && res.Ok {
			t.Fatalf("reviewcore raw float %v unexpectedly accepted", bad)
		}
	}

	// --- UTF-8 / non-ASCII / invalid UTF-8 / NUL / control / Unicode whitespace ---
	utf8Cases := []struct {
		name        string
		s           string
		validStream bool
		validCausal bool
		validOpt    bool
	}{
		{"ascii", "stage-1_ok", true, true, true},
		{"non_ascii_utf8", "café-日本語-🚀", true, true, true},
		{"empty", "", false, false, true},
		{"leading_space", " stage", false, false, true},
		{"unicode_space_ideographic", "\u3000stage", false, false, true},
		{"trailing_nbsp", "stage\u00a0", false, false, true},
		{"nul_byte", "stage\x00x", false, false, false},
		{"c0_control", "stage\x1fx", false, false, false},
		{"c1_control", "stage\u0085x", false, false, false},
		{"invalid_utf8", string([]byte{0xff, 0xfe, 'a'}), false, false, false},
		{"exact_128_ascii", strings.Repeat("x", 128), true, true, true},
		{"over_128_ascii", strings.Repeat("x", 129), false, true, true},
		{"exact_256_ascii", strings.Repeat("x", 256), false, true, true},
		{"over_256_ascii", strings.Repeat("x", 257), false, false, true},
		{"exact_512_ascii", strings.Repeat("x", 512), false, false, true},
		{"over_512_ascii", strings.Repeat("x", 513), false, false, false},
		{"exact_128_multibyte", strings.Repeat("é", 64), true, true, true},   // 64*2 = 128 bytes
		{"over_128_multibyte", strings.Repeat("é", 65), false, true, true},   // 130 bytes
		{"exact_256_multibyte", strings.Repeat("é", 128), false, true, true}, // 256 bytes
		{"over_256_multibyte", strings.Repeat("é", 129), false, false, true}, // 258 bytes
	}
	for _, tc := range utf8Cases {
		if got := validCausalID(tc.s); got != tc.validCausal {
			t.Fatalf("validCausalID(%s): got %v want %v", tc.name, got, tc.validCausal)
		}
		if got := validCausalOptField(tc.s); got != tc.validOpt {
			t.Fatalf("validCausalOptField(%s): got %v want %v", tc.name, got, tc.validOpt)
		}
		stOK, stErr := streamcore.TryValidStreamingId(tc.s)
		gotStream := stErr == nil && stOK
		if gotStream != tc.validCausal {
			t.Fatalf("TryValidStreamingId(%s): got %v (err=%v) want %v", tc.name, gotStream, stErr, tc.validCausal)
		}
		if got := validAccordID(tc.s); got != tc.validStream {
			t.Fatalf("validAccordID(%s): got %v want %v", tc.name, got, tc.validStream)
		}
	}

	// --- streamcore caps: MaxPacketStreamPackets, MaxPacketPayloadBytes, MerkleHeight ---
	if res, err := streamcore.TryValidatePacketSeqBounds(MaxPacketStreamPackets-1, MaxPacketStreamPackets); err != nil || !res.Ok {
		t.Fatalf("streamcore seq at cap (%d): res=%+v err=%v", MaxPacketStreamPackets, res, err)
	}
	if res, err := streamcore.TryValidatePacketSeqBounds(MaxPacketStreamPackets, MaxPacketStreamPackets+1); err != nil || res.Ok {
		t.Fatalf("streamcore seq at cap+1 (%d): expected fail, got res=%+v err=%v", MaxPacketStreamPackets+1, res, err)
	}
	for _, n := range []uint64{0, 1, 2, 3, 4, 5, 16, 17, 65535, 65536, 65537} {
		got, err := streamcore.TryExpectedMerkleHeight(n)
		if err != nil {
			t.Fatalf("TryExpectedMerkleHeight(%d): %v", n, err)
		}
		var want int64
		if n > 1 {
			want = int64(bits.Len64(n - 1))
		}
		if got != want {
			t.Fatalf("TryExpectedMerkleHeight(%d)=%d want %d", n, got, want)
		}
	}

	// --- speccore caps & HECustodyRequirement.RequiredSecretOps ---
	if res, err := speccore.TryCheckSpeculativeInit(speccore.SpeculativeInitReq{
		ForSpec: true, StageFound: true, ProtocolIdStatus: 0, ProtocolIdLen: 4,
		StageIdStatus: 0, StageIdLen: 4, MaxAttempts: maxProtocolV3Attempts,
	}); err != nil || !res.Ok {
		t.Fatalf("speccore max attempts at cap (%d): res=%+v err=%v", maxProtocolV3Attempts, res, err)
	}
	if res, err := speccore.TryCheckSpeculativeInit(speccore.SpeculativeInitReq{
		ForSpec: true, StageFound: true, ProtocolIdStatus: 0, ProtocolIdLen: 4,
		StageIdStatus: 0, StageIdLen: 4, MaxAttempts: maxProtocolV3Attempts + 1,
	}); err != nil || res.Ok {
		t.Fatalf("speccore max attempts at cap+1 (%d): expected fail, got res=%+v err=%v", maxProtocolV3Attempts+1, res, err)
	}
	// Sentinel double-wrap (code 11): both ErrWinnerAlreadyCommitted and ErrAttemptAlreadyPruned match via errors.Is.
	dualErr := mapSpecCoreErr(speccore.SpecResult{Ok: false, Sentinel: 11, FieldCode: 40}, nil, "", ErrProtocolV3Spec)
	if !errors.Is(dualErr, ErrWinnerAlreadyCommitted) || !errors.Is(dualErr, ErrAttemptAlreadyPruned) {
		t.Fatalf("expected dual sentinel wrap for code 11, got %v", dualErr)
	}

	// HE RequiredSecretOps across all V3 modes, invalid modes, >64 byte mode, and invalid UTF-8 mode.
	for _, tc := range []struct {
		name string
		req  HECustodyRequirement
		want HESecretOp
		ok   bool
	}{
		{"public_zero", HECustodyRequirement{Mode: BallotPrivacyPublic}, 0, true},
		{"public_reject_explicit", HECustodyRequirement{Mode: BallotPrivacyPublic, RequiredOps: HESecretOpPaillierKeyGen}, 0, false},
		{"sealed_local_custody", HECustodyRequirement{Mode: BallotPrivacyTwoPhaseSealed, LocalCustody: true}, HESecretOpPaillierKeyGen | HESecretOpPaillierDecryptAndProve, true},
		{"sealed_local_voter", HECustodyRequirement{Mode: BallotPrivacyTwoPhaseSealed, LocalVoterEncrypt: true}, HESecretOpPaillierEncrypt | HESecretOpPaillierProveBit, true},
		{"threshold_local", HECustodyRequirement{Mode: BallotPrivacyThresholdPaillier, LocalCustody: true}, HESecretOpThresholdKeyGen | HESecretOpThresholdShareVerify | HESecretOpThresholdPartialDecrypt, true},
		{"retired_v2_mode", HECustodyRequirement{Mode: "paillier_v2"}, 0, false},
		{"over_64_mode", HECustodyRequirement{Mode: BallotPrivacy(strings.Repeat("x", 65))}, 0, false},
		{"invalid_utf8_mode", HECustodyRequirement{Mode: BallotPrivacy(string([]byte{0xff, 0xfe}))}, 0, false},
	} {
		got, err := tc.req.RequiredSecretOps()
		if tc.ok {
			if err != nil || got != tc.want {
				t.Fatalf("RequiredSecretOps(%s): got (%v, %v), want (%v, nil)", tc.name, got, err, tc.want)
			}
		} else if !errors.Is(err, ErrAccordSpec) {
			t.Fatalf("RequiredSecretOps(%s): expected ErrAccordSpec, got (%v, %v)", tc.name, got, err)
		}
	}

	// --- sodcore: RemediationAuthSigningBytes Kind length 32 vs 33 + invalid UTF-8 + LatentTaintCount cap 64 vs 65 ---
	if res, err := sodcore.TryValidateActorIdentity(sodcore.ActorIdentityReq{
		IdValid: true, PubKeyLen: 32, ModelFamilyValid: true, ConvIdValid: true,
		ForkSourceValid: true, ForkRootValid: true, LatentTaintCount: 64, AllLatentIdsValid: true,
	}); err != nil || !res.Ok {
		t.Fatalf("sodcore LatentTaintCount=64 failed: res=%+v err=%v", res, err)
	}
	if res, err := sodcore.TryValidateActorIdentity(sodcore.ActorIdentityReq{
		IdValid: true, PubKeyLen: 32, ModelFamilyValid: true, ConvIdValid: true,
		ForkSourceValid: true, ForkRootValid: true, LatentTaintCount: 65, AllLatentIdsValid: true,
	}); err != nil || res.Ok {
		t.Fatalf("sodcore LatentTaintCount=65 unexpectedly passed: res=%+v err=%v", res, err)
	}
	if _, err := RemediationAuthSigningBytes(RemediationAuthorization{
		TargetStageID: "s2", FromStageID: "s1", AuthorizedWorkerID: "w1", AuthorizerID: "coord",
		Kind: strings.Repeat("k", 33),
	}); err == nil {
		t.Fatalf("expected error for 33-byte remediation auth Kind")
	}
	if _, err := RemediationAuthSigningBytes(RemediationAuthorization{
		TargetStageID: "s2", FromStageID: "s1", AuthorizedWorkerID: "w1", AuthorizerID: "coord",
		Kind: string([]byte{0xff, 0xfe}),
	}); err == nil {
		t.Fatalf("expected error for invalid UTF-8 remediation auth Kind")
	}

	// --- accordcore: threshold roster quorum edge cases (t=0, t=1, t=n+1, dup authority, exact t=2/n=3) ---
	if res, err := accordcore.TryValidateThresholdRoster(2, 3, []accordcore.ThresholdAuthEntry{
		{Index: 1, Actor: "a1", PubId: "a1", SigningHex: "01", PubValid: true},
		{Index: 2, Actor: "a2", PubId: "a2", SigningHex: "02", PubValid: true},
		{Index: 3, Actor: "a3", PubId: "a3", SigningHex: "03", PubValid: true},
	}); err != nil || !res.Ok {
		t.Fatalf("accordcore valid 2-of-3 roster failed: res=%+v err=%v", res, err)
	}
	if res, err := accordcore.TryValidateThresholdRoster(4, 3, []accordcore.ThresholdAuthEntry{
		{Index: 1, Actor: "a1", PubId: "a1", SigningHex: "01", PubValid: true},
		{Index: 2, Actor: "a2", PubId: "a2", SigningHex: "02", PubValid: true},
		{Index: 3, Actor: "a3", PubId: "a3", SigningHex: "03", PubValid: true},
	}); err != nil || res.Ok {
		t.Fatalf("accordcore invalid 4-of-3 roster unexpectedly passed: res=%+v err=%v", res, err)
	}
	if res, err := accordcore.TryValidateThresholdRoster(2, 2, []accordcore.ThresholdAuthEntry{
		{Index: 1, Actor: "a1", PubId: "a1", SigningHex: "01", PubValid: true},
		{Index: 2, Actor: "a1", PubId: "a1", SigningHex: "02", PubValid: true},
	}); err != nil || res.Ok {
		t.Fatalf("accordcore duplicate authority unexpectedly passed: res=%+v err=%v", res, err)
	}
}

// independentValidIDOracle is an independent Go stdlib oracle for causal/packet ID validation.
func independentValidIDOracle(s string, maxBytes int) bool {
	if len(s) == 0 || len(s) > maxBytes || !utf8.ValidString(s) {
		return false
	}
	if strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// FuzzFariNexWave4Parity performs non-circular differential fuzzing across
// streamcore, sodcore, coordcore, reviewcore, and speccore against independent Go stdlib oracles.
func FuzzFariNexWave4Parity(f *testing.F) {
	f.Add("stage-1", uint64(0), 0.5, uint8(0))
	f.Add("café-日本語-🚀", uint64(1), 0.0, uint8(1))
	f.Add("  WORKER  ", uint64(65536), 1.0, uint8(2))
	f.Add("remediator", uint64(65537), math.NaN(), uint8(3))
	f.Add("a\x00b", uint64(17), math.Inf(1), uint8(4))
	f.Add(string([]byte{0xff, 0xfe, 'x'}), uint64(2), math.Copysign(0, -1), uint8(5))
	f.Add("\u3000lead", uint64(1024), -0.1, uint8(6))
	f.Add(strings.Repeat("é", 64), uint64(1025), 1.1, uint8(7))

	f.Fuzz(func(t *testing.T, s string, n uint64, score float64, modeByte uint8) {
		// 1. streamcore (256B), sodcore ID (256B), and sodcore OptField (512B) validation vs independent Go stdlib oracles.
		want256 := independentValidIDOracle(s, 256)
		stOK, stErr := streamcore.TryValidStreamingId(s)
		if got := (stErr == nil && stOK); got != want256 {
			t.Fatalf("TryValidStreamingId(%q) = %v (err=%v), want %v", s, got, stErr, want256)
		}
		if got := validCausalID(s); got != want256 {
			t.Fatalf("validCausalID(%q) = %v, want %v", s, got, want256)
		}
		wantOpt := len(s) <= maxCausalSoDFieldLen && utf8.ValidString(s)
		if wantOpt {
			for _, r := range s {
				if unicode.IsControl(r) {
					wantOpt = false
					break
				}
			}
		}
		if got := validCausalOptField(s); got != wantOpt {
			t.Fatalf("validCausalOptField(%q) = %v, want %v", s, got, wantOpt)
		}

		// 2. streamcore Merkle height vs independent math/bits oracle.
		boundedN := n % 100000
		gotH, err := streamcore.TryExpectedMerkleHeight(boundedN)
		if err != nil {
			t.Fatalf("TryExpectedMerkleHeight(%d): %v", boundedN, err)
		}
		var wantH int64
		if boundedN > 1 {
			wantH = int64(bits.Len64(boundedN - 1))
		}
		if gotH != wantH {
			t.Fatalf("TryExpectedMerkleHeight(%d) = %d, want %d", boundedN, gotH, wantH)
		}

		// 3. sodcore role normalization vs independent Go strings.ToLower(TrimSpace) oracle.
		gotRole, gotOK := normalizeStageActionRole(s)
		var wantRole StageActionRole
		var wantOK bool
		if utf8.ValidString(s) && len(s) <= 64 {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "worker", "work", "remediator":
				wantRole, wantOK = StageRoleWorker, true
			case "reviewer", "review", "witness":
				wantRole, wantOK = StageRoleReviewer, true
			case "blocking_dissenter", "blocking_dissent", "dissenter", "dissent":
				wantRole, wantOK = StageRoleBlockingDissenter, true
			case "decider", "decide":
				wantRole, wantOK = StageRoleDecider, true
			case "delegator", "delegate":
				wantRole, wantOK = StageRoleDelegator, true
			}
		}
		if gotOK != wantOK || gotRole != wantRole {
			t.Fatalf("normalizeStageActionRole(%q) = (%q, %v), want (%q, %v)", s, gotRole, gotOK, wantRole, wantOK)
		}

		// 4. coordcore cache entry bytes invariant: >= 0 and monotonic with plain_len.
		plainLen := int64(n % (1 << 20))
		cb, err := coordcore.TryCacheEntryBytes(plainLen)
		if err != nil || cb < plainLen {
			t.Fatalf("TryCacheEntryBytes(%d) = (%d, %v), want >= %d", plainLen, cb, err, plainLen)
		}

		// 5. speccore HECustodyRequirement.RequiredSecretOps vs independent bitmask oracle.
		modes := []BallotPrivacy{
			BallotPrivacyPublic, BallotPrivacyTwoPhaseSealed, BallotPrivacyThresholdPaillier,
			BallotPrivacy(s),
		}
		mode := modes[int(modeByte)%len(modes)]
		localCustody := (modeByte & 4) != 0
		localVoter := (modeByte & 8) != 0
		req := HECustodyRequirement{Mode: mode, LocalCustody: localCustody, LocalVoterEncrypt: localVoter}
		gotOps, opsErr := req.RequiredSecretOps()
		var wantOps HESecretOp
		wantErr := false
		switch mode {
		case BallotPrivacyPublic:
			wantOps = 0
		case BallotPrivacyTwoPhaseSealed:
			if localCustody {
				wantOps |= HESecretOpPaillierKeyGen | HESecretOpPaillierDecryptAndProve
			}
			if localVoter {
				wantOps |= HESecretOpPaillierEncrypt | HESecretOpPaillierProveBit
			}
		case BallotPrivacyThresholdPaillier:
			if localCustody {
				wantOps |= HESecretOpThresholdKeyGen | HESecretOpThresholdShareVerify | HESecretOpThresholdPartialDecrypt
			}
			if localVoter {
				wantOps |= HESecretOpPaillierEncrypt | HESecretOpPaillierProveBit
			}
		default:
			wantErr = true
		}
		if wantErr {
			if !errors.Is(opsErr, ErrAccordSpec) {
				t.Fatalf("RequiredSecretOps(%q): expected ErrAccordSpec, got (%v, %v)", mode, gotOps, opsErr)
			}
		} else if opsErr != nil || gotOps != wantOps {
			t.Fatalf("RequiredSecretOps(%q, custody=%v, voter=%v) = (%v, %v), want (%v, nil)", mode, localCustody, localVoter, gotOps, opsErr, wantOps)
		}

		// 6. reviewcore float score acceptance parity vs independent IEEE-754 oracle.
		isNaN := math.IsNaN(score)
		isInf := math.IsInf(score, 0)
		isNegZero := score == 0 && math.Signbit(score)
		safeScore := score
		if isNaN || isInf {
			safeScore = 0
		}
		hex64 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		vres, verr := reviewcore.TryValidateReviewSlotVerdictShape(reviewcore.ReviewSlotVerdictSpec{
			WireGeneration: 3, WireSchema: "nexum.wire/v3", WireProfile: "nexum/review-slot/v1", WireKind: "review_slot_verdict_v3",
			SubjectDigest: hex64, SlotId: "slot-1", AssignmentDigest: hex64, AssignmentEpoch: 1,
			ProtocolId: "proto-1", StageId: "stage-1", TargetDigest: hex64, ReviewerId: hex64,
			ModelFamily: "claude", Severity: "advisory", Approve: true,
			ScoreIsNan: isNaN, ScoreIsInf: isInf, ScoreIsNegZero: isNegZero, Score: safeScore,
			Assessment: "ok", AssessmentDigest: hex64, ChallengeDigest: hex64,
		})
		if verr != nil {
			t.Fatalf("reviewcore score %v: unexpected trap %v", score, verr)
		}
		wantScoreOK := !isNaN && !isInf && !isNegZero && score >= 0.0 && score <= 1.0
		if vres.Ok != wantScoreOK {
			t.Fatalf("reviewcore score %v: got ok=%v want %v (err=%+v)", score, vres.Ok, wantScoreOK, vres.Err)
		}
	})
}
