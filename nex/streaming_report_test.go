package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestStreamingWorkReport_IncrementalAndSealedRoundTrip(t *testing.T) {
	worker, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	workerPub, err := worker.Public()
	if err != nil {
		t.Fatal(err)
	}
	taskID := Hash("streaming-task-1")
	baseTime := time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC)

	report, err := NewStreamingWorkReport(taskID, 1, workerPub.ID())
	if err != nil {
		t.Fatalf("NewStreamingWorkReport: %v", err)
	}

	// Incremental verifier runs concurrently/online as chunks arrive.
	inc, err := NewStreamingReportVerifier(workerPub, taskID, 1)
	if err != nil {
		t.Fatalf("NewStreamingReportVerifier: %v", err)
	}

	chunks := []struct {
		data    []byte
		summary string
		dt      time.Duration
	}{
		{[]byte("chunk-1: AST parse complete"), "parsed module", 0},
		{[]byte("chunk-2: unit tests written"), "wrote tests", 2 * time.Second},
		{[]byte("chunk-3: race tests passed"), "verified -race", 5 * time.Second},
		{[]byte("chunk-4: artifacts hashed"), "artifacts ready", 8 * time.Second},
	}

	for i, c := range chunks {
		cp, err := report.AppendCheckpoint(worker, c.data, c.summary, baseTime.Add(c.dt))
		if err != nil {
			t.Fatalf("AppendCheckpoint(%d): %v", i+1, err)
		}
		if cp.Seq != uint64(i+1) {
			t.Fatalf("Seq = %d, want %d", cp.Seq, i+1)
		}
		// Incremental verification succeeds on each individual chunk and on partial unsealed prefix!
		if err := inc.VerifyNext(cp); err != nil {
			t.Fatalf("inc.VerifyNext(%d): %v", i+1, err)
		}
		if err := VerifyStreamingWorkReport(workerPub, report); err != nil {
			t.Fatalf("VerifyStreamingWorkReport prefix(%d): %v", i+1, err)
		}
	}
	if inc.Count() != 4 {
		t.Fatalf("inc.Count() = %d, want 4", inc.Count())
	}

	root, err := report.SealSigned(worker, "all 4 checkpoints complete")
	if err != nil {
		t.Fatalf("SealSigned: %v", err)
	}
	if !protocolHash(root) || report.SealedRootDigest != root || !report.Sealed {
		t.Fatalf("invalid seal state: root=%q sealed=%v", root, report.Sealed)
	}
	if err := inc.VerifySeal(report.FinalSummary, report.SealedRootDigest, report.SealSignature); err != nil {
		t.Fatalf("inc.VerifySeal: %v", err)
	}
	if err := VerifyStreamingWorkReport(workerPub, report); err != nil {
		t.Fatalf("VerifyStreamingWorkReport sealed: %v", err)
	}
	if err := VerifyStreamingWorkReportStrict(workerPub, report); err != nil {
		t.Fatalf("VerifyStreamingWorkReportStrict signed seal: %v", err)
	}

	// JSON round-trip preserves exact offline verification.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded StreamingWorkReport
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStreamingWorkReport(workerPub, &decoded); err != nil {
		t.Fatalf("VerifyStreamingWorkReport after JSON round-trip: %v", err)
	}
	if err := VerifyStreamingWorkReportStrict(workerPub, &decoded); err != nil {
		t.Fatalf("VerifyStreamingWorkReportStrict after JSON round-trip: %v", err)
	}

	// Also verify Seal (without SealSignature) path: accepted by VerifyStreamingWorkReport,
	// rejected fail-closed by VerifyStreamingWorkReportStrict against relay truncation+re-seal.
	report2, err := NewStreamingWorkReport(taskID, 2, workerPub.ID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := report2.AppendCheckpoint(worker, []byte("solo"), "solo", baseTime); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStreamingWorkReportStrict(workerPub, report2); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("VerifyStreamingWorkReportStrict on unsealed report got %v want ErrStreamingSealIntegrity", err)
	}
	root2, err := report2.Seal("solo complete")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !protocolHash(root2) {
		t.Fatalf("unexpected Seal root: %q", root2)
	}
	if err := VerifyStreamingWorkReport(workerPub, report2); err != nil {
		t.Fatalf("VerifyStreamingWorkReport(Seal): %v", err)
	}
	if err := VerifyStreamingWorkReportStrict(workerPub, report2); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("VerifyStreamingWorkReportStrict on unsigned Seal got %v want ErrStreamingSealIntegrity", err)
	}

	// Verify exact domain separation string "nexum/streaming-report/v3\x00".
	msg, err := streamingCheckpointSigningBytes(report2.Checkpoints[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(msg[:len(StreamingReportSignatureDomain)]) != "nexum/streaming-report/v3\x00" {
		t.Fatalf("domain prefix mismatch: %q", msg[:len(StreamingReportSignatureDomain)])
	}
	if !ed25519.Verify(workerPub.Signing, msg, report2.Checkpoints[0].Signature) {
		t.Fatal("raw Ed25519 verification against domain-separated payload failed")
	}
}

func TestStreamingWorkReport_FailClosedAdversarialCases(t *testing.T) {
	worker, _ := NewIdentity()
	otherWorker, _ := NewIdentity()
	workerPub, _ := worker.Public()
	otherPub, _ := otherWorker.Public()
	taskID := Hash("adv-task")
	now := time.Date(2026, 12, 9, 20, 30, 0, 0, time.UTC)

	buildSealed := func(t *testing.T) *StreamingWorkReport {
		t.Helper()
		r, err := NewStreamingWorkReport(taskID, 3, workerPub.ID())
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if _, err := r.AppendCheckpoint(worker, []byte{byte('a' + i), byte(i)}, "step", now.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.SealSigned(worker, "sealed ok"); err != nil {
			t.Fatal(err)
		}
		return r
	}

	base := buildSealed(t)

	// 1. Append or re-seal after seal must fail closed.
	if _, err := base.AppendCheckpoint(worker, []byte("extra"), "post-seal", now.Add(10*time.Second)); !errors.Is(err, ErrStreamingReportSealed) {
		t.Fatalf("post-seal AppendCheckpoint got %v, want ErrStreamingReportSealed", err)
	}
	if _, err := base.Seal("again"); !errors.Is(err, ErrStreamingReportSealed) {
		t.Fatalf("double Seal got %v, want ErrStreamingReportSealed", err)
	}

	// 2. Wrong worker identity on AppendCheckpoint fails closed.
	rWrongSign, _ := NewStreamingWorkReport(taskID, 1, workerPub.ID())
	if _, err := rWrongSign.AppendCheckpoint(otherWorker, []byte("x"), "x", now); !errors.Is(err, ErrStreamingSignature) {
		t.Fatalf("wrong signer AppendCheckpoint got %v, want ErrStreamingSignature", err)
	}

	// 3. Missing seq (delete middle checkpoint [0, 2]).
	missingSeq := base.Clone()
	missingSeq.Checkpoints = []WorkCheckpoint{missingSeq.Checkpoints[0], missingSeq.Checkpoints[2]}
	if err := VerifyStreamingWorkReport(workerPub, missingSeq); !errors.Is(err, ErrStreamingSeq) {
		t.Fatalf("missing seq got %v, want ErrStreamingSeq", err)
	}

	// 4. Duplicate / reordered seq.
	dupSeq := base.Clone()
	dupSeq.Checkpoints[1].Seq = 1
	if err := VerifyStreamingWorkReport(workerPub, dupSeq); !errors.Is(err, ErrStreamingSeq) {
		t.Fatalf("duplicate seq got %v, want ErrStreamingSeq", err)
	}

	// 5. Broken PrevCheckpointHash.
	brokenPrev := base.Clone()
	brokenPrev.Checkpoints[1].PrevCheckpointHash = Hash("wrong-prev")
	if err := VerifyStreamingWorkReport(workerPub, brokenPrev); !errors.Is(err, ErrStreamingPrevHash) {
		t.Fatalf("broken prev hash got %v, want ErrStreamingPrevHash", err)
	}

	// 6. Tampered ChunkBytes (ChunkSHA256 unchanged).
	tamperedBytes := base.Clone()
	tamperedBytes.Checkpoints[1].ChunkBytes[0] ^= 0x01
	if err := VerifyStreamingWorkReport(workerPub, tamperedBytes); !errors.Is(err, ErrStreamingChunkDigest) {
		t.Fatalf("tampered ChunkBytes got %v, want ErrStreamingChunkDigest", err)
	}

	// 7. Tampered ChunkBytes + updated ChunkSHA256 (invalidates signature).
	tamperedHashAndBytes := base.Clone()
	tamperedHashAndBytes.Checkpoints[1].ChunkBytes = []byte("evil-payload")
	sum := sha256.Sum256(tamperedHashAndBytes.Checkpoints[1].ChunkBytes)
	tamperedHashAndBytes.Checkpoints[1].ChunkSHA256 = hex.EncodeToString(sum[:])
	if err := VerifyStreamingWorkReport(workerPub, tamperedHashAndBytes); !errors.Is(err, ErrStreamingSignature) {
		t.Fatalf("tampered ChunkBytes+ChunkSHA256 got %v, want ErrStreamingSignature", err)
	}

	// 8. Invalid signature / wrong verifier Public key.
	badSig := base.Clone()
	badSig.Checkpoints[0].Signature[0] ^= 0xff
	if err := VerifyStreamingWorkReport(workerPub, badSig); !errors.Is(err, ErrStreamingSignature) {
		t.Fatalf("corrupted signature got %v, want ErrStreamingSignature", err)
	}
	if err := VerifyStreamingWorkReport(otherPub, base); !errors.Is(err, ErrStreamingSignature) {
		t.Fatalf("wrong workerPub got %v, want ErrStreamingSignature", err)
	}

	// 9. Post-seal mutations fail closed with ErrStreamingSealIntegrity:
	// (a) Mutated FinalSummary
	mutSummary := base.Clone()
	mutSummary.FinalSummary = "forged summary"
	if err := VerifyStreamingWorkReport(workerPub, mutSummary); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("post-seal mutated FinalSummary got %v, want ErrStreamingSealIntegrity", err)
	}
	// (b) Mutated SealedRootDigest
	mutRoot := base.Clone()
	mutRoot.SealedRootDigest = Hash("forged-root")
	if err := VerifyStreamingWorkReport(workerPub, mutRoot); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("post-seal mutated SealedRootDigest got %v, want ErrStreamingSealIntegrity", err)
	}
	// (c) Stripped Sealed=false while seal fields remain
	unsealedFlag := base.Clone()
	unsealedFlag.Sealed = false
	if err := VerifyStreamingWorkReport(workerPub, unsealedFlag); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("post-seal Sealed=false got %v, want ErrStreamingSealIntegrity", err)
	}
	// (d) Appended validly signed chunk #4 onto an already-sealed report!
	unsealedExtra, _ := NewStreamingWorkReport(taskID, 3, workerPub.ID())
	for i := 0; i < 4; i++ {
		if _, err := unsealedExtra.AppendCheckpoint(worker, []byte{byte('a' + i), byte(i)}, "step", now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	postSealAppend := base.Clone()
	postSealAppend.Checkpoints = append(postSealAppend.Checkpoints, unsealedExtra.Checkpoints[3])
	if err := VerifyStreamingWorkReport(workerPub, postSealAppend); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("post-seal appended chunk got %v, want ErrStreamingSealIntegrity", err)
	}
	// (e) Truncated chunk #3 and re-computed SealedRootDigest without valid SealSignature
	reSealedTrunc := base.Clone()
	reSealedTrunc.Checkpoints = reSealedTrunc.Checkpoints[:2]
	reSealedTrunc.Sealed = false
	reSealedTrunc.SealedRootDigest = ""
	tmpSig := reSealedTrunc.SealSignature
	reSealedTrunc.SealSignature = nil
	if _, err := reSealedTrunc.Seal("truncated!"); err != nil {
		t.Fatal(err)
	}
	reSealedTrunc.SealSignature = tmpSig
	if err := VerifyStreamingWorkReport(workerPub, reSealedTrunc); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("post-seal truncated+forged root got %v, want ErrStreamingSealIntegrity", err)
	}

	// 10. Empty report fails closed.
	emptyReport, _ := NewStreamingWorkReport(taskID, 1, workerPub.ID())
	if _, err := emptyReport.Seal("nothing"); !errors.Is(err, ErrStreamingReport) {
		t.Fatalf("empty Seal got %v, want ErrStreamingReport", err)
	}
	if err := VerifyStreamingWorkReport(workerPub, emptyReport); !errors.Is(err, ErrStreamingReport) {
		t.Fatalf("empty verify got %v, want ErrStreamingReport", err)
	}
}
