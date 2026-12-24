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
