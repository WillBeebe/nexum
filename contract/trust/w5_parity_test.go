package trust_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

func signRawTrustEvent(t *testing.T, ctx context.Context, signer contract.Signer, e trust.Event, at time.Time) nex.SignedPacket {
	t.Helper()
	pub, err := signer.Public()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	sid := "key-event/v1/" + hex.EncodeToString(sum[:])
	gen, err := nex.PacketGenesisHash(sid, nex.PacketKindAudit, pub.ID())
	if err != nil {
		t.Fatal(err)
	}
	pkt, err := signer.SignPacket(ctx, nex.SignedPacket{
		Version:        nex.PacketVersionV1,
		StreamID:       sid,
		Kind:           nex.PacketKindAudit,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: gen,
		AuthorID:       pub.ID(),
		CreatedAtUTC:   at.UTC().Format(time.RFC3339Nano),
		PayloadBytes:   body,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func assertFailure(t *testing.T, err error, wantCode, wantField string) {
	t.Helper()
	var fail *contract.Failure
	if !errors.As(err, &fail) || fail.Code != wantCode || fail.Field != wantField {
		t.Fatalf("got err=%v want %s:%s", err, wantCode, wantField)
	}
}

func TestDelegateAndRotateRejectOversizedReason(t *testing.T) {
	ctx := context.Background()
	store, err := trust.NewFileKeyLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	rootSigner, err := contract.NewLocalSigner(testIdentity(t, "root-reason"))
	if err != nil {
		t.Fatal(err)
	}
	rootPub, err := rootSigner.Public()
	if err != nil {
		t.Fatal(err)
	}
	rep1Pub, err := testIdentity(t, "rep1-reason").Public()
	if err != nil {
		t.Fatal(err)
	}
	rep2Pub, err := testIdentity(t, "rep2-reason").Public()
	if err != nil {
		t.Fatal(err)
	}

	const domain = "lab.example"
	t1 := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	exp := t1.Add(time.Hour)

	baseDel := trust.Event{
		Schema:   trust.EventSchema,
		Domain:   domain,
		Sequence: "1",
		Previous: emptySHA256(),
		Op:       "delegate",
		Next: &trust.Delegation{
			Principal: "speculum",
			Role:      "reporter",
			Scope:     "repo:demo",
			Key:       rep1Pub,
			NotBefore: t1.Format(time.RFC3339Nano),
			NotAfter:  exp.Format(time.RFC3339Nano),
		},
	}

	validDelPkt, err := store.Append(ctx, rootSigner, baseDel, t1)
	if err != nil {
		t.Fatalf("valid delegate Append failed: %v", err)
	}
	h1 := trust.Head{Sequence: "1", Hash: mustHash(t, validDelPkt)}

	baseRot := trust.Event{
		Schema:   trust.EventSchema,
		Domain:   domain,
		Sequence: "2",
		Previous: h1.Hash,
		Op:       "rotate",
		Target:   rep1Pub.ID(),
		Next: &trust.Delegation{
			Principal: "speculum",
			Role:      "reporter",
			Scope:     "repo:demo",
			Key:       rep2Pub,
			NotBefore: t2.Format(time.RFC3339Nano),
			NotAfter:  exp.Format(time.RFC3339Nano),
		},
	}

	badReasons := []struct {
		name   string
		reason string
	}{
		{name: "short_1B", reason: "x"},
		{name: "exact_32B", reason: strings.Repeat("x", 32)},
		{name: "oversized_33B", reason: strings.Repeat("x", 33)},
		{name: "oversized_128B", reason: strings.Repeat("y", 128)},
	}

	// 1. FileKeyLog.Append must reject non-empty Reason (including >32 bytes) on delegate, rotate, and invalid revoke.
	for _, tc := range badReasons {
		t.Run("append_delegate_"+tc.name, func(t *testing.T) {
			ev := baseDel
			ev.Reason = tc.reason
			_, err := store.Append(ctx, rootSigner, ev, t1)
			assertFailure(t, err, contract.CodeMalformed, "transition")
		})
		t.Run("append_rotate_"+tc.name, func(t *testing.T) {
			ev := baseRot
			ev.Reason = tc.reason
			_, err := store.Append(ctx, rootSigner, ev, t2)
			assertFailure(t, err, contract.CodeMalformed, "transition")
		})
		t.Run("append_revoke_"+tc.name, func(t *testing.T) {
			ev := trust.Event{
				Schema:   trust.EventSchema,
				Domain:   domain,
				Sequence: "2",
				Previous: h1.Hash,
				Op:       "revoke",
				Target:   rep1Pub.ID(),
				Reason:   tc.reason,
			}
			_, err := store.Append(ctx, rootSigner, ev, t2)
			assertFailure(t, err, contract.CodeMalformed, "transition")
		})
	}

	// 2. trust.ReplayPinned and trust.ReplayAdvance must reject directly signed events carrying >32-byte Reason.
	for _, tc := range badReasons {
		t.Run("replay_delegate_"+tc.name, func(t *testing.T) {
			ev := baseDel
			ev.Reason = tc.reason
			pkt := signRawTrustEvent(t, ctx, rootSigner, ev, t1)
			head := trust.Head{Sequence: "1", Hash: mustHash(t, pkt)}
			cp, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
				Schema:  trust.CheckpointSchema,
				Domain:  domain,
				Head:    head,
				Expires: exp.Format(time.RFC3339Nano),
			}, t1)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := trust.BuildBundle([]nex.SignedPacket{pkt}, cp)
			if err != nil {
				t.Fatal(err)
			}
			anchor := trust.Anchor{Root: rootPub, Domain: domain, Floor: head, MaxAge: time.Hour}
			_, err = trust.ReplayPinned(bundle, anchor, t1.Add(10*time.Second))
			assertFailure(t, err, contract.CodeMalformed, "transition")
			_, err = trust.ReplayAdvance(bundle, anchor, t1.Add(10*time.Second))
			assertFailure(t, err, contract.CodeMalformed, "transition")
		})

		t.Run("replay_rotate_"+tc.name, func(t *testing.T) {
			ev := baseRot
			ev.Reason = tc.reason
			pkt2 := signRawTrustEvent(t, ctx, rootSigner, ev, t2)
			head2 := trust.Head{Sequence: "2", Hash: mustHash(t, pkt2)}
			cp2, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
				Schema:  trust.CheckpointSchema,
				Domain:  domain,
				Head:    head2,
				Expires: exp.Format(time.RFC3339Nano),
			}, t2)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := trust.BuildBundle([]nex.SignedPacket{validDelPkt, pkt2}, cp2)
			if err != nil {
				t.Fatal(err)
			}
			anchor := trust.Anchor{Root: rootPub, Domain: domain, Floor: h1, MaxAge: time.Hour}
			_, err = trust.ReplayAdvance(bundle, anchor, t2.Add(10*time.Second))
			assertFailure(t, err, contract.CodeMalformed, "transition")
			anchor2 := trust.Anchor{Root: rootPub, Domain: domain, Floor: head2, MaxAge: time.Hour}
			_, err = trust.ReplayPinned(bundle, anchor2, t2.Add(10*time.Second))
			assertFailure(t, err, contract.CodeMalformed, "transition")
		})

		t.Run("replay_revoke_"+tc.name, func(t *testing.T) {
			ev := trust.Event{
				Schema:   trust.EventSchema,
				Domain:   domain,
				Sequence: "2",
				Previous: h1.Hash,
				Op:       "revoke",
				Target:   rep1Pub.ID(),
				Reason:   tc.reason,
			}
			pkt2 := signRawTrustEvent(t, ctx, rootSigner, ev, t2)
			head2 := trust.Head{Sequence: "2", Hash: mustHash(t, pkt2)}
			cp2, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
				Schema:  trust.CheckpointSchema,
				Domain:  domain,
				Head:    head2,
				Expires: exp.Format(time.RFC3339Nano),
			}, t2)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := trust.BuildBundle([]nex.SignedPacket{validDelPkt, pkt2}, cp2)
			if err != nil {
				t.Fatal(err)
			}
			anchor := trust.Anchor{Root: rootPub, Domain: domain, Floor: head2, MaxAge: time.Hour}
			_, err = trust.ReplayPinned(bundle, anchor, t2.Add(10*time.Second))
			assertFailure(t, err, contract.CodeMalformed, "transition")
		})
	}
}
