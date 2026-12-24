package adapter

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/mater/effect"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestFariAdapterCapsAndUTF8Boundaries(t *testing.T) {
	// validateID exact cap 128 accepted, 129 rejected, UTF-8 preserved, forbidden bytes rejected.
	if err := validateID(strings.Repeat("a", 128)); err != nil {
		t.Fatalf("128-byte ID should pass, got %v", err)
	}
	if err := validateID(strings.Repeat("a", 129)); !errors.Is(err, ErrItem) {
		t.Fatalf("129-byte ID should fail with ErrItem, got %v", err)
	}
	if err := validateID("tenant-catēna-αβγ"); err != nil {
		t.Fatalf("non-ASCII UTF-8 ID should pass, got %v", err)
	}
	if err := validateID(strings.Repeat("é", 64)); err != nil { // 128 bytes
		t.Fatalf("128-byte UTF-8 ID should pass, got %v", err)
	}
	if err := validateID(strings.Repeat("é", 65)); !errors.Is(err, ErrItem) { // 130 bytes
		t.Fatalf("130-byte UTF-8 ID should fail, got %v", err)
	}
	for _, bad := range []string{"", " lead", "trail ", "a/b", "a\\b", "a\x00b", string([]byte{0xff, 'a'})} {
		if err := validateID(bad); !errors.Is(err, ErrItem) {
			t.Fatalf("bad ID %q should fail with ErrItem, got %v", bad, err)
		}
	}

	// validateVaultFilename exact cap 200 vs 201 + reserved patterns.
	if err := validateVaultFilename(strings.Repeat("f", 200)); err != nil {
		t.Fatalf("200-byte filename should pass, got %v", err)
	}
	if err := validateVaultFilename(strings.Repeat("f", 201)); !errors.Is(err, ErrItem) {
		t.Fatalf("201-byte filename should fail, got %v", err)
	}
	for _, bad := range []string{".", "..", ".pending-abc", "foo.lock", "a/b", "a\x00b"} {
		if err := validateVaultFilename(bad); !errors.Is(err, ErrItem) {
			t.Fatalf("bad filename %q should fail, got %v", bad, err)
		}
	}

	// Large checkpoint head (>4096 bytes) must NOT fail due to any Fari Utf8 cap!
	coord := &Coordinator{}
	if _, err := coord.Issue("owner-α"); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	bigHead := strings.Repeat("h", 8192)
	if err := coord.RecordCheckpoint(bigHead); err != nil {
		t.Fatalf("RecordCheckpoint(8192B): %v", err)
	}
	if _, err := coord.StopAndFence("owner-α"); err != nil {
		t.Fatalf("StopAndFence: %v", err)
	}
	if _, err := coord.Activate("owner-β", bigHead); err != nil {
		t.Fatalf("Activate(8192B head): %v", err)
	}

	// Large EffectRecord Namespace & ConfirmEvidence (>512 bytes) preserved without truncation!
	intent := EffectIntent{Tenant: "t-1", EffectID: "e-1", AgreementID: "a-1", Evidence: "ev"}
	bigNS := strings.Repeat("n", 1024)
	bigEv := strings.Repeat("x", 1024)
	rec := EffectRecord{
		Version: EffectRecordVersion, Intent: intent, Digest: effectDigest(intent),
		Namespace: bigNS, Phase: EffectPhaseConfirmed, Status: EffectPhaseConfirmed,
		Confirmed: true, ConfirmEvidence: bigEv,
	}
	norm, rewrite, err := normalizeEffect(rec, "t-1", "e-1")
	if err != nil {
		t.Fatalf("normalizeEffect: %v", err)
	}
	if rewrite || norm.Namespace != bigNS || norm.ConfirmEvidence != bigEv {
		t.Fatalf("normalizeEffect altered large fields: rewrite=%v nsLen=%d evLen=%d", rewrite, len(norm.Namespace), len(norm.ConfirmEvidence))
	}

	// Retry backoff cap & overflow safety at extreme attempts.
	gotMax := backoff(RetryPolicy{InitialBackoff: 50 * time.Millisecond, MaxBackoff: 2 * time.Second}, 1_000_000)
	if gotMax != 2*time.Second {
		t.Fatalf("backoff(1e6) = %v, want 2s", gotMax)
	}
	gotOverflow := backoff(RetryPolicy{InitialBackoff: time.Duration(math.MaxInt64 / 2), MaxBackoff: time.Duration(math.MaxInt64)}, 10)
	if gotOverflow != time.Duration(math.MaxInt64) {
		t.Fatalf("backoff overflow = %v, want MaxInt64", gotOverflow)
	}

	// Mater query parity across full matrix of outcomes/errors/legacy/idempotent.
	for _, outcome := range []DestinationOutcome{OutcomeConfirmed, OutcomeNotDispatched, OutcomeUnknown, "other"} {
		for _, qerr := range []error{nil, ErrFenced, ErrAdmissionStopped, ErrEffectRejected} {
			for _, legacy := range []bool{false, true} {
				for _, idem := range []bool{false, true} {
					cmp := CompareEffectQueryParity(outcome, qerr, legacy, idem, "matrix")
					if !cmp.Match {
						t.Fatalf("Mater parity mismatch for (%q,%v,%v,%v): %+v", outcome, qerr, legacy, idem, cmp)
					}
					if qerr != nil && (errors.Is(qerr, ErrFenced) || errors.Is(qerr, ErrAdmissionStopped)) && cmp.Mater != effect.Hold {
						t.Fatalf("fenced/stopped query must Hold, got %+v", cmp)
					}
				}
			}
		}
	}
}

func FuzzFariAdapterIDAndBackoffParity(f *testing.F) {
	f.Add("tenant-1", int64(50_000_000), int64(2_000_000_000), int64(5))
	f.Add("catēna-αβγ", int64(0), int64(0), int64(100))
	f.Add("bad/id", int64(-1), int64(100), int64(0))
	f.Add(strings.Repeat("x", 129), int64(10), int64(1000), int64(64))
	f.Add(string([]byte{0xff, 'a'}), int64(1), int64(math.MaxInt64), int64(999))
	f.Fuzz(func(t *testing.T, id string, initNS, maxNS, attempts int64) {
		// Independent oracle for validateID:
		wantValid := len(id) >= 1 && len(id) <= 128 && strings.TrimSpace(id) == id && utf8.ValidString(id) && !strings.ContainsAny(id, "/\\\x00")
		gotErr := validateID(id)
		if wantValid && gotErr != nil {
			t.Fatalf("validateID(%q) failed unexpectedly: %v", id, gotErr)
		}
		if !wantValid && !errors.Is(gotErr, ErrItem) {
			t.Fatalf("validateID(%q) = %v, want ErrItem", id, gotErr)
		}

		// Independent oracle for retry backoff:
		effInit := initNS
		if effInit <= 0 {
			effInit = int64(50 * time.Millisecond)
		}
		effMax := maxNS
		if effMax <= 0 {
			effMax = int64(2 * time.Second)
		}
		wantD := effInit
		for i := int64(1); i < attempts && i < 128; i++ {
			if wantD >= effMax/2 {
				wantD = effMax
				break
			}
			wantD *= 2
		}
		if wantD > effMax {
			wantD = effMax
		}
		res, err := adaptercore.TryRetryNormalizeAndBackoffNs(initNS, maxNS, attempts)
		if err != nil {
			t.Fatalf("TryRetryNormalizeAndBackoffNs trap: %v", err)
		}
		if res.F0 != effInit || res.F1 != effMax || res.F2 != wantD {
			t.Fatalf("backoff mismatch (%d,%d,%d): got=%+v want=(%d,%d,%d)", initNS, maxNS, attempts, res, effInit, effMax, wantD)
		}
	})
}

func TestFariAdapterW5BoundariesAndParity(t *testing.T) {
	// 1. Authority classification precedence: DropNext > missingTranscriptOnFinalize, Accord non-definitive phase.
	base := AuthenticatedResponse{Version: Version, Tenant: "t", AgreementID: "a", RequestID: "r"}
	resp, err := classifyAuthority(base, "protocol", "h", "complete", "accepted", nex.ErrTerminalBindingMismatch, true, true)
	if !errors.Is(err, ErrLostResponse) || resp.Kind != ResultUncertain || resp.Definitive || resp.Error != "" {
		t.Fatalf("DropNext precedence failed: resp=%+v err=%v", resp, err)
	}
	resp2, err2 := classifyAuthority(base, "protocol", "h", "complete", "accepted", nex.ErrTerminalBindingMismatch, false, true)
	if !errors.Is(err2, nex.ErrTerminalBindingMismatch) || resp2.Kind != ResultRefused || resp2.Definitive {
		t.Fatalf("missingTranscriptOnFinalize failed: resp=%+v err=%v", resp2, err2)
	}
	resp3, err3 := classifyAccord(base, "", "", "", errors.Join(nex.ErrAccordPhase, nex.ErrAccordStale))
	if !errors.Is(err3, nex.ErrAccordPhase) || resp3.Kind != ResultRefused || resp3.Definitive {
		t.Fatalf("Accord non-definitive phase must take precedence: resp=%+v err=%v", resp3, err3)
	}

	// 2. Encode protocol & accord normalization + boundary failures (UTF-8 / oversized / stale AccordID).
	pNorm, err := normalizeProtocolCommandV3(ProtocolCommandV3{
		ProtocolID: "p-1", RequestID: "r-1", Action: ProtocolActionCreateV3,
		Spec: &nex.ProtocolSpecV3{ProtocolID: "p-1"},
	})
	if err != nil || pNorm.WireGeneration != nex.WireGenerationV3 || pNorm.WireKind != nex.WireKindProtocolSpecV3 {
		t.Fatalf("normalizeProtocolCommandV3 failed: %+v %v", pNorm, err)
	}
	if _, err := normalizeProtocolCommandV3(ProtocolCommandV3{Action: "bad\naction"}); !errors.Is(err, nex.ErrWireKindMismatch) {
		t.Fatalf("bad action with newline should fail ErrWireKindMismatch, got %v", err)
	}
	if res, fErr := adapterw5.TryEncodeAccordStep(true, true, true, 0, "", "accord_public_v3", true, false, false, 0, "", "", false); fErr != nil || res.Ok || res.Err != "ErrAccordStale" {
		t.Fatalf("expected ErrAccordStale on mismatched accord id: res=%+v err=%v", res, fErr)
	}

	// 3. SQL signed/unsigned cast boundary guards (negative & MaxInt64 overflow).
	if res, fErr := adapterw5.TrySqlRowScanValidate(-1, 0); fErr != nil || res.Ok || res.Err != "ErrCorrupt" {
		t.Fatalf("negative scan gen should fail ErrCorrupt: res=%+v err=%v", res, fErr)
	}
	if res, fErr := adapterw5.TrySqlRowWriteBounds(uint64(math.MaxInt64)+1, 0); fErr != nil || res.Ok || res.Err != "ErrGenerationOverflow" {
		t.Fatalf("write bounds MaxInt64+1 should fail ErrGenerationOverflow: res=%+v err=%v", res, fErr)
	}
	if res, fErr := adapterw5.TrySqlMintNextGen(uint64(math.MaxInt64)); fErr != nil || res.Ok || res.Err != "ErrGenerationOverflow" {
		t.Fatalf("mint next gen MaxInt64 should fail ErrGenerationOverflow: res=%+v err=%v", res, fErr)
	}
	if res, fErr := adapterw5.TrySqlOpenedTokenCheck(0, 1, 0, false); fErr != nil || res.Ok || res.Err != "ErrCorrupt" {
		t.Fatalf("gen 0 non-empty token should fail ErrCorrupt: res=%+v err=%v", res, fErr)
	}

	// 4. Effect dispatch bounds (negative & MaxInt64 overflow).
	if res, fErr := adapterw5.TryEffectApplyDispatchStep("intended", true, math.MaxInt64); fErr != nil || res.Ok || res.Err != "ErrCorrupt" {
		t.Fatalf("effect attempts MaxInt64 should fail ErrCorrupt: res=%+v err=%v", res, fErr)
	}
	if res, fErr := adapterw5.TryEffectApplyDispatchStep("intended", true, -1); fErr != nil || res.Ok || res.Err != "ErrCorrupt" {
		t.Fatalf("effect attempts -1 should fail ErrCorrupt: res=%+v err=%v", res, fErr)
	}

	// 5. Outbox coherence uint64 max wrap-around & admission fail-closed latch.
	if keep, fErr := adapterw5.TryOutboxCoherenceAfterBoxWrite(true, math.MaxUint64, 0, true, 1, 1, true, 1, 2, true); fErr != nil || keep {
		t.Fatalf("coherence must reject uint64 max wrap: keep=%v err=%v", keep, fErr)
	}
	if latched, fErr := adapterw5.TryOutboxSyncStoppedFromGate(true, true, false); fErr != nil || !latched.F0 || !latched.F1 {
		t.Fatalf("unpersisted stop latch must stay closed: got=%+v err=%v", latched, fErr)
	}

	// 6. Vault subpath UTF-8/newline/NUL & lock bump wrap.
	if sub, err := isSubpath("/tmp/base", "/tmp/base/sub\tname"); err != nil || !sub {
		t.Fatalf("isSubpath tab-containing child should succeed: sub=%v err=%v", sub, err)
	}
	if sub, err := isSubpath("/tmp/base", "/tmp/base"); err != nil || sub {
		t.Fatalf("isSubpath self should be false: sub=%v err=%v", sub, err)
	}
	if sub, err := isSubpath("/tmp/base", "/tmp/other"); err != nil || sub {
		t.Fatalf("isSubpath sibling should be false: sub=%v err=%v", sub, err)
	}
	if _, err := isSubpath("/tmp/base", "/tmp/base/bad\xff"); !errors.Is(err, ErrStorageDir) {
		t.Fatalf("invalid UTF-8 path must fail closed ErrStorageDir, got %v", err)
	}
	if bump, fErr := adapterw5.TryVaultBumpLockState(true, 42, math.MaxUint64); fErr != nil || !bump.F0 {
		t.Fatalf("lock bump at MaxUint64 must request new state: bump=%+v err=%v", bump, fErr)
	}
}
