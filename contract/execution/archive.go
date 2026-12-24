package execution

import (
	"reflect"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/internal/execw5"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

// Trace is a historical observation, never a Review. ReportedOutcome, even
// "complete", is a host statement; native checks are required for reliance.
type Trace struct {
	Grant, Receipt  attest.Historical
	ReportedOutcome string
}

// RunOperators is a trusted mapping, not a claim in the receipt.
type RunOperators struct{ Host, Worker string }

// TraceArchive checks both historical signatures and their linkage to the same
// grant, host and manifest. The caller retains independent original issuer
// records (want), method and manifest pins, and current clock/key status.
func TraceArchive(grant, receipt attest.Archive, anchor trust.Anchor, pins attest.TimePins, operators RunOperators, want Expected, manifest contract.Ref, now time.Time) (Trace, error) {
	var zero Trace
	g := want.Grant
	bad := wire.Fail(contract.CodeWrongContext, "historical_run")
	preDec, preErr := execw5.TryTraceArchivePre(
		want.Domain == anchor.Domain,
		g.Schema == GrantSchema,
		g.Host == want.Issuer,
		pins.SignerOperator == "",
		wire.Identifier.MatchString(operators.Host) && wire.Identifier.MatchString(operators.Worker),
	)
	if eerr := mapExecErr(preDec, preErr, contract.CodeWrongContext, "historical_run"); eerr != nil {
		return zero, eerr
	}
	pins.Excluded = append([]string{operators.Host, operators.Worker}, pins.Excluded...)
	req := attest.Expect{Domain: want.Domain, Principal: want.Issuer, Role: "grant_issuer", Scope: want.Scope, Audience: want.Audience, Kind: GrantSchema, Subject: g.Session, Attempt: &g.Attempt, MaxAge: want.MaxAge, MaxBytes: wire.BodyLimit}
	gv, err := attest.VerifyHistorical(grant, anchor, pins, req, now)
	if err != nil {
		return zero, err
	}
	var actual ExecutionGrant
	if err := wire.Decode(grant.Payload, wire.BodyLimit, &actual); err != nil {
		return zero, err
	}
	start, ok := wire.Time(g.NotBefore)
	end, valid := wire.Time(g.Expires)
	if !ok || !valid || !start.Before(end) || !reflect.DeepEqual(actual, g) || !gv.Latest.Before(end) {
		return zero, bad
	}
	var gp nex.SignedPacket
	var ga attest.Attestation
	if wire.Decode(grant.Packet, wire.PacketLimit, &gp) != nil || wire.Decode(gp.PayloadBytes, wire.BodyLimit, &ga) != nil || ga.Expires != g.Expires {
		return zero, bad
	}
	req.Principal = g.Host
	req.Role = "host_attester"
	req.Kind = ReceiptSchema
	req.Manifest = &manifest
	rv, err := attest.VerifyHistorical(receipt, anchor, pins, req, now)
	if err != nil {
		return zero, err
	}
	var r SandboxAttestation
	var m nex.EvidenceManifest
	if err := wire.Decode(receipt.Payload, wire.BodyLimit, &r); err != nil {
		return zero, err
	}
	if err := wire.Decode(receipt.Manifest, 1<<20, &m); err != nil {
		return zero, err
	}
	if gv.SignerID == rv.SignerID || gv.CheckedAt != rv.CheckedAt || r.Schema != ReceiptSchema || r.GrantID != gv.PacketID || r.GrantSHA256 != wire.Hash(grant.Payload) || r.Host != g.Host || r.Session != g.Session || r.Reservation != g.Reservation || r.Attempt != g.Attempt {
		return zero, bad
	}
	ended, ok := wire.Time(r.Ended)
	if !ok || ended.Before(gv.Latest) || ended.After(rv.Earliest) {
		return zero, bad
	}
	match := false
	for _, input := range m.Inputs {
		if input.Name == "execution_grant" {
			match = input.Ref.Digest == r.GrantSHA256 && input.Ref.Size == uint64(len(grant.Payload)) && input.Ref.MediaType == "application/json"
		}
	}
	if !match {
		return zero, bad
	}
	started, startedOK := wire.Time(r.Started)
	var resMatched bool
	if r.Result != nil {
		size, sizeOK := wire.Number(r.Result.Size)
		for _, out := range m.Outputs {
			if out.Name == "result" {
				resMatched = sizeOK && out.Ref.Digest == r.Result.SHA256 && out.Ref.Size == size && out.Ref.MediaType == r.Result.MediaType
			}
		}
	}
	outDec, outErr := execw5.TryTraceArchiveOutcome(execw5.TraceArchiveOutcomeSpec{
		Outcome:       boundedExecStr(r.Outcome, 32),
		StartedEmpty:  r.Started == "",
		StartedOk:     startedOK,
		StartedSec:    started.Unix(),
		StartedNsec:   int64(started.Nanosecond()),
		StartSec:      start.Unix(),
		StartNsec:     int64(start.Nanosecond()),
		GvLatestSec:   gv.Latest.Unix(),
		GvLatestNsec:  int64(gv.Latest.Nanosecond()),
		EndedSec:      ended.Unix(),
		EndedNsec:     int64(ended.Nanosecond()),
		EndSec:        end.Unix(),
		EndNsec:       int64(end.Nanosecond()),
		HasResult:     r.Result != nil,
		JournalHeadOk: wire.Digest.MatchString(r.JournalHead),
		ResMatched:    resMatched,
	})
	if eerr := mapExecErr(outDec, outErr, contract.CodeWrongContext, "historical_run"); eerr != nil {
		return zero, eerr
	}
	return Trace{Grant: gv, Receipt: rv, ReportedOutcome: r.Outcome}, nil
}
