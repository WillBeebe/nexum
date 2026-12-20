package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

func TestReturnHandoffV3(t *testing.T) {
	res, err := execute()
	if err != nil {
		t.Fatal(err)
	}
	got := res.summary
	if !got.Verified || got.Phase != "complete" || got.WorkOutcome != nex.WorkSpecDefect ||
		got.Resolution != "reject" || got.Outcome != nex.TaskRejected ||
		got.Disposition != nex.DispositionRetry || !got.DissentPreserved {
		t.Fatalf("unexpected return-handoff summary: %+v", got)
	}
	if len(got.Artifacts) != 1 || got.Artifacts[0].Name != "failure-record" {
		t.Fatalf("expected failure-record artifact, got %+v", got.Artifacts)
	}
	if len(got.SuccessorDigests) != 1 {
		t.Fatalf("expected 1 successor digest, got %v", got.SuccessorDigests)
	}

	var buf bytes.Buffer
	if err := runTo(&buf); err != nil {
		t.Fatal(err)
	}
	var decoded outputSummary
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Verified || !decoded.DissentPreserved || decoded.Outcome != nex.TaskRejected {
		t.Fatalf("unexpected JSON summary: %+v", decoded)
	}
}

func TestReturnHandoffV3RejectsTampering(t *testing.T) {
	res, err := execute()
	if err != nil {
		t.Fatal(err)
	}
	tampered := res.bundle
	tampered.Terminal.Outcome = nex.TaskAccepted
	if _, err := nex.VerifyProtocolV3EvidenceBundle(tampered, res.pins); err == nil {
		t.Fatal("expected tampered ProtocolV3EvidenceBundle to fail verification")
	}
}
