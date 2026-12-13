package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

type custodyFixture struct {
	authorID  Identity
	authorPub Public
	w1ID      Identity
	w1Pub     Public
	w2ID      Identity
	w2Pub     Public
	now       time.Time
	policy    CustodyPolicy
	claim     BoundaryProofClaim
}

func mustCustodyIdentity(t *testing.T) (Identity, Public) {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	return id, pub
}

func makeCustodyFixture(t *testing.T, namespace string, selective bool) custodyFixture {
	t.Helper()
	authorID, authorPub := mustCustodyIdentity(t)
	w1ID, w1Pub := mustCustodyIdentity(t)
	w2ID, w2Pub := mustCustodyIdentity(t)
	now := time.Date(2026, 12, 13, 7, 0, 0, 0, time.UTC)

	builder, err := NewPacketStreamBuilder(authorID, "stream-custody-1", PacketKindBundle, 3, DefaultPacketPayloadBytes)
	if err != nil {
		t.Fatalf("NewPacketStreamBuilder: %v", err)
	}
	chunks := [][]byte{
		[]byte("bundle-chunk-0-header"),
		[]byte("bundle-chunk-1-payload"),
		[]byte("bundle-chunk-2-internal-notes"),
	}
	for i, ch := range chunks {
		if _, err := builder.AppendPacket(ch, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("AppendPacket[%d]: %v", i, err)
		}
	}
	manifest, err := builder.Manifest("custody stream")
	if err != nil {
		t.Fatalf("Manifest: %v", err)
	}
	seal, err := builder.Seal("custody seal")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	allPkts := builder.Packets()
	indices := []uint64{0, 1, 2}
	if selective {
		indices = []uint64{0, 1}
	}
	selected := make([]SignedPacket, 0, len(indices))
	proofs := make([]PacketMerkleProof, 0, len(indices))
	h := sha256.New()
	for _, idx := range indices {
		selected = append(selected, allPkts[idx])
		_, _ = h.Write(allPkts[idx].PayloadBytes)
		pr, err := builder.ProofAt(idx)
		if err != nil {
			t.Fatalf("ProofAt(%d): %v", idx, err)
		}
		proofs = append(proofs, pr)
	}
	payloadDigest := hex.EncodeToString(h.Sum(nil))

	receiptDigest := Hash("exec-receipt-1")
	reviewBind := ComputeCustodyReviewBinding("swm-custody-test", namespace, "stream-custody-1", payloadDigest, receiptDigest)
	rev1, err := SignGradedReview(w1ID, GradedReview{
		ProtocolID:      "swm-custody-test",
		StageID:         namespace,
		TargetDigest:    payloadDigest,
		ReviewerID:      w1Pub.ID(),
		ModelFamily:     "google",
		Severity:        SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "verified bundle slice",
		ChallengeDigest: reviewBind,
	})
	if err != nil {
		t.Fatalf("SignGradedReview(w1): %v", err)
	}
	rev2, err := SignGradedReview(w2ID, GradedReview{
		ProtocolID:      "swm-custody-test",
		StageID:         namespace,
		TargetDigest:    payloadDigest,
		ReviewerID:      w2Pub.ID(),
		ModelFamily:     "anthropic",
		Severity:        SeverityMinor,
		Approve:         true,
		Score:           0.92,
		Assessment:      "independently verified",
		ChallengeDigest: reviewBind,
	})
	if err != nil {
		t.Fatalf("SignGradedReview(w2): %v", err)
	}

	pinned := map[string]PinnedWitness{
		w1Pub.ID(): {Public: w1Pub, OperatorID: "op-alpha"},
		w2Pub.ID(): {Public: w2Pub, OperatorID: "op-beta"},
	}
	policy := DefaultCustodyPolicy(namespace, pinned, 2)
	sod := CausalSoDProofBundle{
		Actors: []ActorIdentity{
			{ID: authorPub.ID(), PubKey: append([]byte(nil), authorPub.Signing...), ModelFamily: "google", ConvID: "conv-author"},
			{ID: w1Pub.ID(), PubKey: append([]byte(nil), w1Pub.Signing...), ModelFamily: "google", ConvID: "conv-w1"},
			{ID: w2Pub.ID(), PubKey: append([]byte(nil), w2Pub.Signing...), ModelFamily: "anthropic", ConvID: "conv-w2"},
		},
		Stages: []StageArtifactEvent{{
			StageID:           "stage-release",
			Generation:        1,
			WorkerID:          authorPub.ID(),
			Reviewers:         []string{w1Pub.ID(), w2Pub.ID()},
			ArtifactLineageID: payloadDigest,
		}},
	}
	var actionReply []byte
	if namespace == CustodyNamespaceRelease {
		actionReply = []byte("signed-action-card-reply")
	}
	claim := BoundaryProofClaim{
		Version:                BoundaryClaimVersionV1,
		ClaimID:                "claim-001",
		SwarmID:                "swm-custody-test",
		Namespace:              namespace,
		IdempotencyKey:         "idem-001",
		PayloadKind:            PacketKindBundle,
		PayloadSHA256:          payloadDigest,
		BrokerID:               "broker-enclave-1",
		AuthorPub:              authorPub,
		Manifest:               manifest,
		Seal:                   seal,
		SelectedPackets:        selected,
		Proofs:                 proofs,
		ExecutionReceiptDigest: receiptDigest,
		Reviews:                []GradedReview{rev1, rev2},
		SoDBundle:              sod,
		ActionReply:            actionReply,
		CreatedAtUTC:           now.Format(time.RFC3339Nano),
		ExpiresAtUTC:           now.Add(30 * time.Minute).Format(time.RFC3339Nano),
	}
	return custodyFixture{
		authorID:  authorID,
		authorPub: authorPub,
		w1ID:      w1ID,
		w1Pub:     w1Pub,
		w2ID:      w2ID,
		w2Pub:     w2Pub,
		now:       now.Add(5 * time.Minute),
		policy:    policy,
		claim:     claim,
	}
}

func TestDefaultCustodyPolicyActionCardOnlyOnRelease(t *testing.T) {
	_, p1 := mustCustodyIdentity(t)
	_, p2 := mustCustodyIdentity(t)
	pinned := map[string]PinnedWitness{
		p1.ID(): {Public: p1, OperatorID: "op-a"},
		p2.ID(): {Public: p2, OperatorID: "op-b"},
	}
	if !DefaultCustodyPolicy(CustodyNamespaceRelease, pinned, 2).RequireActionCard {
		t.Fatal("expected release to require ActionCard by default")
	}
	for _, ns := range []string{CustodyNamespaceGitPush, CustodyNamespaceCI, CustodyNamespaceWebhook} {
		if DefaultCustodyPolicy(ns, pinned, 2).RequireActionCard {
			t.Fatalf("expected namespace %q not to require ActionCard by default", ns)
		}
	}
}

func TestVerifyBoundaryProofClaimSelectiveAndComplete(t *testing.T) {
	for _, selective := range []bool{true, false} {
		fx := makeCustodyFixture(t, CustodyNamespaceRelease, selective)
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); err != nil {
			t.Fatalf("selective=%v unexpected error: %v", selective, err)
		}
	}
	// RequireCompleteStream rejects omitted packet index 2.
	fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
	fx.policy.RequireCompleteStream = true
	if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyClaim) {
		t.Fatalf("expected ErrCustodyClaim for incomplete stream, got %v", err)
	}
}

func TestVerifyBoundaryProofClaimActionCardEnforcement(t *testing.T) {
	rel := makeCustodyFixture(t, CustodyNamespaceRelease, true)
	rel.claim.ActionReply = nil
	if err := VerifyBoundaryProofClaim(rel.claim, rel.policy, rel.now); !errors.Is(err, ErrCustodyActionCardRequired) {
		t.Fatalf("expected ErrCustodyActionCardRequired on release, got %v", err)
	}
	for _, ns := range []string{CustodyNamespaceGitPush, CustodyNamespaceCI, CustodyNamespaceWebhook} {
		fx := makeCustodyFixture(t, ns, true)
		fx.claim.ActionReply = nil
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); err != nil {
			t.Fatalf("namespace %q should allow empty ActionReply, got %v", ns, err)
		}
	}
}

func TestVerifyBoundaryProofClaimRejectsDarkKinds(t *testing.T) {
	for _, dark := range []PacketKind{PacketKindTranscript, PacketKindREPLLog} {
		if !IsDarkPacketKind(dark) {
			t.Fatalf("expected %q to be dark", dark)
		}
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx.policy.AllowedKinds = append(fx.policy.AllowedKinds, dark)
		if err := fx.policy.Validate(); !errors.Is(err, ErrCustodyDisallowedKind) {
			t.Fatalf("policy allowed dark kind %q: got %v", dark, err)
		}
		fx2 := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx2.claim.PayloadKind = dark
		if err := VerifyBoundaryProofClaim(fx2.claim, fx2.policy, fx2.now); !errors.Is(err, ErrCustodyDisallowedKind) {
			t.Fatalf("claim allowed dark kind %q: got %v", dark, err)
		}
	}
}

func TestVerifyBoundaryProofClaimAdversarialRejections(t *testing.T) {
	t.Run("unpinned_witness", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		rogueID, roguePub := mustCustodyIdentity(t)
		rogueRev, err := SignGradedReview(rogueID, GradedReview{
			ProtocolID:      "proto-custody-1",
			StageID:         "stage-release",
			TargetDigest:    fx.claim.PayloadSHA256,
			ReviewerID:      roguePub.ID(),
			ModelFamily:     "google",
			Severity:        SeverityAdvisory,
			Approve:         true,
			Score:           1.0,
			Assessment:      "self-minted",
			ChallengeDigest: Hash("rogue"),
		})
		if err != nil {
			t.Fatal(err)
		}
		fx.claim.Reviews[1] = rogueRev
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyUnpinnedWitness) {
			t.Fatalf("expected ErrCustodyUnpinnedWitness, got %v", err)
		}
	})

	t.Run("author_as_witness", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx.policy.PinnedWitnesses[fx.authorPub.ID()] = PinnedWitness{Public: fx.authorPub, OperatorID: "op-self"}
		selfRev, err := SignGradedReview(fx.authorID, GradedReview{
			ProtocolID:      "proto-custody-1",
			StageID:         "stage-release",
			TargetDigest:    fx.claim.PayloadSHA256,
			ReviewerID:      fx.authorPub.ID(),
			ModelFamily:     "google",
			Severity:        SeverityAdvisory,
			Approve:         true,
			Score:           1.0,
			Assessment:      "lgtm myself",
			ChallengeDigest: Hash("self"),
		})
		if err != nil {
			t.Fatal(err)
		}
		fx.claim.Reviews[1] = selfRev
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation, got %v", err)
		}
	})

	t.Run("broker_overlap", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx.claim.BrokerID = fx.authorPub.ID()
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation for broker==author, got %v", err)
		}
		fx2 := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx2.claim.BrokerID = fx2.w1Pub.ID()
		if err := VerifyBoundaryProofClaim(fx2.claim, fx2.policy, fx2.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation for broker==witness, got %v", err)
		}
	})

	t.Run("same_operator_collusion", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		_, p3 := mustCustodyIdentity(t)
		fx.policy.PinnedWitnesses[fx.w2Pub.ID()] = PinnedWitness{Public: fx.w2Pub, OperatorID: "op-alpha"}
		fx.policy.PinnedWitnesses[p3.ID()] = PinnedWitness{Public: p3, OperatorID: "op-gamma"}
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation, got %v", err)
		}
	})

	t.Run("duplicate_witness", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx.claim.Reviews[1] = fx.claim.Reviews[0]
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim, got %v", err)
		}
	})

	t.Run("non_approval_review", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		rej, err := SignGradedReview(fx.w2ID, GradedReview{
			ProtocolID:      fx.claim.SwarmID,
			StageID:         fx.claim.Namespace,
			TargetDigest:    fx.claim.PayloadSHA256,
			ReviewerID:      fx.w2Pub.ID(),
			ModelFamily:     "anthropic",
			Severity:        SeverityBlocking,
			Approve:         false,
			Score:           0.1,
			Assessment:      "reject",
			ChallengeDigest: ComputeCustodyReviewBinding(fx.claim.SwarmID, fx.claim.Namespace, fx.claim.Manifest.StreamID, fx.claim.PayloadSHA256, fx.claim.ExecutionReceiptDigest),
		})
		if err != nil {
			t.Fatal(err)
		}
		fx.claim.Reviews[1] = rej
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim, got %v", err)
		}
	})

	t.Run("mismatched_target_digest", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		badRev, err := SignGradedReview(fx.w2ID, GradedReview{
			ProtocolID:      fx.claim.SwarmID,
			StageID:         fx.claim.Namespace,
			TargetDigest:    Hash("other-payload"),
			ReviewerID:      fx.w2Pub.ID(),
			ModelFamily:     "anthropic",
			Severity:        SeverityAdvisory,
			Approve:         true,
			Score:           0.9,
			Assessment:      "wrong target",
			ChallengeDigest: ComputeCustodyReviewBinding(fx.claim.SwarmID, fx.claim.Namespace, fx.claim.Manifest.StreamID, fx.claim.PayloadSHA256, fx.claim.ExecutionReceiptDigest),
		})
		if err != nil {
			t.Fatal(err)
		}
		fx.claim.Reviews[1] = badRev
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyPayloadMismatch) {
			t.Fatalf("expected ErrCustodyPayloadMismatch, got %v", err)
		}
	})

	t.Run("cross_namespace_and_receipt_replay", func(t *testing.T) {
		ciFx := makeCustodyFixture(t, CustodyNamespaceCI, true)
		ciFx.claim.Namespace = CustodyNamespaceGitPush
		ciFx.policy.Namespace = CustodyNamespaceGitPush
		if err := VerifyBoundaryProofClaim(ciFx.claim, ciFx.policy, ciFx.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim on cross-namespace replay, got %v", err)
		}
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx.claim.ExecutionReceiptDigest = Hash("different-receipt")
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim on receipt digest mismatch, got %v", err)
		}
	})

	t.Run("payload_tamper_and_merkle_tamper", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx.claim.SelectedPackets[0].PayloadBytes[0] ^= 0xff
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim on tampered packet, got %v", err)
		}
		fx2 := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		b := []byte(fx2.claim.Proofs[0].Siblings[0])
		if b[0] == 'a' {
			b[0] = 'b'
		} else {
			b[0] = 'a'
		}
		fx2.claim.Proofs[0].Siblings[0] = string(b)
		if err := VerifyBoundaryProofClaim(fx2.claim, fx2.policy, fx2.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim on tampered merkle proof, got %v", err)
		}
	})

	t.Run("unsorted_seq", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx.claim.SelectedPackets[0], fx.claim.SelectedPackets[1] = fx.claim.SelectedPackets[1], fx.claim.SelectedPackets[0]
		fx.claim.Proofs[0], fx.claim.Proofs[1] = fx.claim.Proofs[1], fx.claim.Proofs[0]
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim on unsorted seq, got %v", err)
		}
	})

	t.Run("expired_and_overlong_ttl_and_non_utc", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now.Add(2*time.Hour)); !errors.Is(err, ErrCustodyExpired) {
			t.Fatalf("expected ErrCustodyExpired, got %v", err)
		}
		fx.claim.ExpiresAtUTC = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodyExpired) {
			t.Fatalf("expected ErrCustodyExpired for overlong TTL, got %v", err)
		}
		fx2 := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx2.claim.CreatedAtUTC = "2026-12-13T07:00:00+00:00"
		if err := VerifyBoundaryProofClaim(fx2.claim, fx2.policy, fx2.now); !errors.Is(err, ErrCustodyClaim) {
			t.Fatalf("expected ErrCustodyClaim for non-Z timestamp, got %v", err)
		}
	})

	t.Run("sod_bundle_missing_author_or_witness_worker", func(t *testing.T) {
		fx := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		other := makeCausalActor(t, "other-worker", "google", "conv-other", "", "")
		fx.claim.SoDBundle.Actors = append(fx.claim.SoDBundle.Actors, other)
		fx.claim.SoDBundle.Stages[0].WorkerID = other.ID
		if err := VerifyBoundaryProofClaim(fx.claim, fx.policy, fx.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation for missing author stage, got %v", err)
		}
		fx2 := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx2.claim.SoDBundle.Stages = append(fx2.claim.SoDBundle.Stages, StageArtifactEvent{
			StageID:    "stage-prior",
			Generation: 1,
			WorkerID:   fx2.w1Pub.ID(),
		})
		if err := VerifyBoundaryProofClaim(fx2.claim, fx2.policy, fx2.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation for witness authoring prior stage, got %v", err)
		}
		fx3 := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx3.claim.SoDBundle.Stages[0].ArtifactLineageID = Hash("unrelated-artifact")
		if err := VerifyBoundaryProofClaim(fx3.claim, fx3.policy, fx3.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation for unbound artifact_lineage_id, got %v", err)
		}
		fx4 := makeCustodyFixture(t, CustodyNamespaceGitPush, true)
		fx4.claim.SoDBundle.Actors[1].PubKey[0] ^= 0xff
		if err := VerifyBoundaryProofClaim(fx4.claim, fx4.policy, fx4.now); !errors.Is(err, ErrCustodySoDViolation) {
			t.Fatalf("expected ErrCustodySoDViolation for witness pub_key mismatch, got %v", err)
		}
	})
}

func TestComputeBoundaryClaimDigestDeterministic(t *testing.T) {
	fx := makeCustodyFixture(t, CustodyNamespaceRelease, true)
	d1, err := ComputeBoundaryClaimDigest(fx.claim)
	if err != nil {
		t.Fatalf("ComputeBoundaryClaimDigest: %v", err)
	}
	d2, err := ComputeBoundaryClaimDigest(fx.claim)
	if err != nil || d1 != d2 {
		t.Fatalf("digest mismatch: %q vs %q (err=%v)", d1, d2, err)
	}
	fx.claim.IdempotencyKey = "idem-002"
	d3, err := ComputeBoundaryClaimDigest(fx.claim)
	if err != nil || d1 == d3 {
		t.Fatalf("expected digest change on field mutation")
	}
}
