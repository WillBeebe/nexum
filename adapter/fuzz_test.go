package adapter

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

func fuzzBuildPayloadSeeds(tb testing.TB) (opRaw, protoRaw []byte, opAgreementID, opID, protoAgreementID, protoOpID string) {
	tb.Helper()
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	buyer, err := nex.NewIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	seller, err := nex.NewIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	witness, err := nex.NewIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	bp, err := buyer.Public()
	if err != nil {
		tb.Fatal(err)
	}
	sp, err := seller.Public()
	if err != nil {
		tb.Fatal(err)
	}
	wp, err := witness.Public()
	if err != nil {
		tb.Fatal(err)
	}

	c, err := nex.New("work.bounty", bp, sp, 10, "fuzz adapter seed", now, now.Add(time.Hour))
	if err != nil {
		tb.Fatal(err)
	}
	op := nex.Operation{
		ID: "op-lock-1",
		Command: nex.Command{
			Terms:    c.ID(),
			Head:     c.Head(),
			Action:   "lock",
			Evidence: "checked",
		},
	}
	opRaw, err = EncodeOperation(op, nex.Sign(buyer, "operation", op), now)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := DecodePayload(opRaw); err != nil {
		tb.Fatalf("valid operation seed failed DecodePayload: %v", err)
	}

	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   "fuzz-adapter-proto-v3",
		Nonce:        "fuzz-nonce",
		Purpose:      "Fuzz adapter SignedPayload",
		Participants: []nex.Public{bp, sp, wp},
		Stages: []nex.StageSpec{
			{
				ID:               "work",
				Entry:            true,
				Terminal:         true,
				Kind:             nex.StageKindWork,
				AllowedWorkers:   []string{sp.ID()},
				AllowedWitnesses: []string{wp.ID()},
				AllowedDeciders:  []string{bp.ID()},
				Quorum:           &nex.WitnessQuorum{RequiredM: 1, TotalN: 1},
			},
		},
		ReviewPolicy: nex.GradedReviewPolicy{BlockOnCritical: true, MinAverageScore: 0.5},
	}
	if err := spec.Validate(); err != nil {
		tb.Fatal(err)
	}
	cmd := ProtocolCommandV3{
		ProtocolID: spec.ProtocolID,
		RequestID:  "req-create-1",
		Action:     ProtocolActionCreateV3,
		Spec:       &spec,
	}
	sig, err := SignProtocolCommandV3(buyer, cmd)
	if err != nil {
		tb.Fatal(err)
	}
	protoRaw, err = EncodeProtocol(cmd, sig)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := DecodePayload(protoRaw); err != nil {
		tb.Fatalf("valid protocol seed failed DecodePayload: %v", err)
	}

	return opRaw, protoRaw, c.ID(), op.ID, spec.ProtocolID, cmd.RequestID
}

func fuzzPruneOutboxBoxes(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".box") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func FuzzDecodePayload(f *testing.F) {
	opRaw, protoRaw, opAgreementID, opID, protoAgreementID, protoOpID := fuzzBuildPayloadSeeds(f)

	// Open one reusable outbox outside f.Fuzz to avoid unbounded directoryLocks growth
	// and per-iteration mkdir/fsync overhead.
	outboxDir := filepath.Join(f.TempDir(), "fuzz-outbox")
	outboxKey := bytes.Repeat([]byte{0x7c}, 32)
	outbox, err := OpenOutbox(outboxDir, outboxKey)
	if err != nil {
		f.Fatal(err)
	}
	outbox.Quota = 32
	outbox.HistoryLimit = 64

	// Valid seeds.
	f.Add(opRaw, "tenant-a", opAgreementID, opID, "dest-1", uint8(0))
	f.Add(protoRaw, "tenant-a", protoAgreementID, protoOpID, "dest-1", uint8(1))

	// Mutated & edge-case seeds (including rejected V2 legacy payloads).
	f.Add([]byte(`{`), "tenant-a", opAgreementID, opID, "dest-1", uint8(0))
	f.Add([]byte(`{}`), "tenant-a", opAgreementID, opID, "dest-1", uint8(0))
	f.Add([]byte(`null`), "", "", "", "", uint8(2))
	f.Add([]byte(`{"version":2,"kind":"agreement","operation":{"ID":"op-1"},"signature":"AQ=="}`), "tenant-a", opAgreementID, "op-1", "dest-1", uint8(0))
	f.Add([]byte(`{"version":1,"kind":"agreement","operation":{"ID":"op-1"},"command":{"RequestID":"r","ProtocolID":"p"},"signature":"AQ=="}`), "tenant-a", opAgreementID, "op-1", "dest-1", uint8(0))
	f.Add([]byte(`{"version":1,"kind":"agreement","operation":{"ID":"op-1"},"signature":""}`), "tenant-a", opAgreementID, "op-1", "dest-1", uint8(0))
	f.Add([]byte(`{"version":1,"kind":"protocol","command":{"RequestID":"r","ProtocolID":"p"},"signature":"AQ==","height":1}`), "tenant-a", "p", "r", "dest-1", uint8(1))
	f.Add([]byte(`{"version":1,"kind":"protocol","protocol":{"wire_generation":2,"wire_schema":"nexum.wire/v3","wire_kind":"protocol_spec_v3","protocol_id":"p","request_id":"r","action":"create"},"signature":"AQ=="}`), "tenant-a", "p", "r", "dest-1", uint8(1))
	f.Add([]byte(`{"version":1,"kind":"unknown-kind","operation":{"ID":"op-1"},"signature":"AQ=="}`), "tenant-a", "a", "op-1", "dest-1", uint8(2))
	// Path-traversal / NUL / whitespace IDs in OutboundItem.
	f.Add(opRaw, "../escape", opAgreementID, opID, "dest-1", uint8(0))
	f.Add(opRaw, "tenant-a", opAgreementID, "bad\x00id", "dest-1", uint8(0))
	f.Add(opRaw, " tenant ", opAgreementID, opID, "dest-1", uint8(0))

	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	writes := 0

	f.Fuzz(func(t *testing.T, raw []byte, itemTenant, agreementID, itemOpID, dest string, kindSel uint8) {
		payload, decErr := DecodePayload(raw)
		if decErr == nil {
			if payload.Version != Version {
				t.Fatalf("DecodePayload accepted wrong version %d", payload.Version)
			}
			if len(payload.Signature) == 0 {
				t.Fatal("DecodePayload accepted empty signature")
			}
			switch payload.Kind {
			case KindAgreement:
				if payload.Operation == nil || payload.Protocol != nil || payload.Accord != nil || payload.Operation.ID == "" {
					t.Fatalf("DecodePayload accepted invalid agreement payload: %+v", payload)
				}
			case KindProtocol:
				if payload.Protocol == nil || payload.Operation != nil || payload.Accord != nil || payload.Protocol.RequestID == "" || payload.Protocol.ProtocolID == "" {
					t.Fatalf("DecodePayload accepted invalid protocol payload: %+v", payload)
				}
			case KindAccord:
				if payload.Accord == nil || payload.Operation != nil || payload.Protocol != nil || payload.Accord.RequestID == "" || payload.Accord.AccordID == "" {
					t.Fatalf("DecodePayload accepted invalid accord payload: %+v", payload)
				}
			}

			// Fail-closed mutation checks on valid decoded SignedPayload.
			badVer := payload
			badVer.Version = Version + 1
			if encoded, err := json.Marshal(badVer); err == nil {
				if _, err := DecodePayload(encoded); err == nil {
					t.Fatal("DecodePayload accepted wrong version")
				}
			}

			noSig := payload
			noSig.Signature = nil
			if encoded, err := json.Marshal(noSig); err == nil {
				if _, err := DecodePayload(encoded); err == nil {
					t.Fatal("DecodePayload accepted missing signature")
				}
			}

			badKind := payload
			badKind.Kind = Kind("invalid-unknown-kind")
			if encoded, err := json.Marshal(badKind); err == nil {
				if _, err := DecodePayload(encoded); err == nil {
					t.Fatal("DecodePayload accepted unknown kind")
				}
			}

			dual := payload
			dual.Kind = KindProtocol
			dual.Operation = &nex.Operation{ID: "op-dual"}
			dual.Protocol = &ProtocolCommandV3{
				WireGeneration: nex.WireGenerationV3,
				WireSchema:     nex.WireSchemaV3,
				WireKind:       nex.WireKindProtocolTranscriptV3,
				ProtocolID:     "proto-dual",
				RequestID:      "req-dual",
				Action:         ProtocolActionTranscriptV3,
				Transcript:     &nex.ProtocolV3Transcript{ProtocolID: "proto-dual"},
			}
			if encoded, err := json.Marshal(dual); err == nil {
				if _, err := DecodePayload(encoded); err == nil {
					t.Fatal("DecodePayload accepted both Operation and Protocol set")
				}
			}
		}

		// Validate Outbox.Enqueue with fuzzed metadata (must never panic).
		var kind Kind
		switch kindSel % 4 {
		case 0:
			kind = KindAgreement
		case 1:
			kind = KindProtocol
		case 2:
			kind = KindAccord
		default:
			kind = Kind("invalid-unknown-kind")
		}
		fuzzedItem := OutboundItem{
			Version:      Version,
			Tenant:       itemTenant,
			AgreementID:  agreementID,
			OperationID:  itemOpID,
			Kind:         kind,
			SignedObject: raw,
			Destination:  dest,
			CreatedAt:    now,
		}
		enqErr := outbox.Enqueue(fuzzedItem)
		if enqErr == nil {
			if decErr != nil {
				t.Fatalf("Outbox.Enqueue accepted item whose SignedObject failed DecodePayload (%v)", decErr)
			}
			writes++
			rec, getErr := outbox.Get(fuzzedItem.Tenant, fuzzedItem.OperationID)
			if getErr != nil {
				t.Fatalf("Outbox.Get failed right after Enqueue: %v", getErr)
			}
			if !bytes.Equal(rec.Item.SignedObject, raw) {
				t.Fatal("Outbox.Get returned altered SignedObject bytes")
			}
		}

		// When DecodePayload succeeds, also verify Outbox.Enqueue enforces
		// exact metadata binding (mismatched kind/agreement/operation must fail closed).
		if decErr == nil && (payload.Kind == KindAgreement || payload.Kind == KindProtocol || payload.Kind == KindAccord) {
			var wantAgID, wantOpID string
			var wrongKind Kind
			switch payload.Kind {
			case KindAgreement:
				wantAgID = payload.Operation.Command.Terms
				wantOpID = payload.Operation.ID
				wrongKind = KindProtocol
			case KindProtocol:
				wantAgID = payload.Protocol.ProtocolID
				wantOpID = payload.Protocol.RequestID
				wrongKind = KindAgreement
			case KindAccord:
				wantAgID = payload.Accord.AccordID
				wantOpID = payload.Accord.RequestID
				wrongKind = KindProtocol
			}

			base := OutboundItem{
				Version:      Version,
				Tenant:       "fuzz-tenant",
				AgreementID:  wantAgID,
				OperationID:  wantOpID,
				Kind:         payload.Kind,
				SignedObject: raw,
				Destination:  "dest-fuzz",
				CreatedAt:    now,
			}

			// Mismatched Kind must always fail.
			mismatchKind := base
			mismatchKind.Kind = wrongKind
			if outbox.Enqueue(mismatchKind) == nil {
				t.Fatal("Outbox.Enqueue accepted Kind mismatch")
			}

			// Mismatched OperationID must always fail.
			mismatchOp := base
			mismatchOp.OperationID = wantOpID + "-x"
			if outbox.Enqueue(mismatchOp) == nil {
				t.Fatal("Outbox.Enqueue accepted OperationID mismatch")
			}

			// Mismatched AgreementID must always fail.
			mismatchAg := base
			mismatchAg.AgreementID = wantAgID + "-x"
			if outbox.Enqueue(mismatchAg) == nil {
				t.Fatal("Outbox.Enqueue accepted AgreementID mismatch")
			}

			// Well-bound item must succeed (unless IDs themselves violate validateID or size > 64 KiB) and never panic.
			if err := outbox.Enqueue(base); err == nil {
				writes++
				if _, err := outbox.Get(base.Tenant, base.OperationID); err != nil {
					t.Fatalf("Outbox.Get failed for well-bound item: %v", err)
				}
			}
		}

		if writes >= 16 {
			fuzzPruneOutboxBoxes(outboxDir)
			writes = 0
		}
	})
}
