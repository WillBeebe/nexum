package execution

import (
	"bytes"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/internal/execw5"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	maxMounts           = 128
	maxListEntries      = 64
	maxObservationBytes = 64 << 20
)

func boundedExecStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return ""
}

func mapExecErr(dec execw5.ExecDecision, ferr error, fallbackCode, fallbackField string) error {
	if ferr != nil {
		return wire.Fail(fallbackCode, fallbackField)
	}
	if dec.Ok {
		return nil
	}
	if dec.Detail != "" {
		return wire.FailDetail(dec.Code, dec.Field, dec.Detail)
	}
	return wire.Fail(dec.Code, dec.Field)
}

func knownControl(name string) bool {
	ok, err := execw5.TryKnownControl(boundedExecStr(name, 64))
	return err == nil && ok
}

// StandardVerifier implements Verifier for live grant admission preflight and
// post-run review against current trust snapshots and trusted local Checks.
type StandardVerifier struct {
	codec attest.Codec
}

var _ Verifier = (*StandardVerifier)(nil)

// NewVerifier returns a StandardVerifier backed by attest.NewCodec().
func NewVerifier() *StandardVerifier {
	return &StandardVerifier{codec: attest.NewCodec()}
}

func buildLimitsSpec(lim Limits) execw5.GrantLimitsSpec {
	posOK := true
	for _, pos := range []string{lim.CPUMilli, lim.MemoryBytes, lim.TimeoutSeconds, lim.MaxOpenFiles, lim.ComputeCredits} {
		n, ok := wire.Number(pos)
		if !ok || n == 0 {
			posOK = false
			break
		}
	}
	_, spendOK := wire.Number(lim.SpendUSDMicros)

	var models []execw5.ModelItem
	if lim.Models != nil && len(lim.Models) <= maxListEntries {
		models = make([]execw5.ModelItem, len(lim.Models))
		for i, m := range lim.Models {
			tok, tokOK := wire.Number(m.Tokens)
			usd, usdOK := wire.Number(m.USDMicros)
			models[i] = execw5.ModelItem{
				IdValid: wire.Identifier.MatchString(m.ID),
				Id:      boundedExecStr(m.ID, 256),
				TokOk:   tokOK,
				Tok:     tok,
				UsdOk:   usdOK,
				Usd:     usd,
			}
		}
	}

	var mounts []execw5.MountItem
	if lim.Mounts != nil && len(lim.Mounts) <= maxMounts {
		mounts = make([]execw5.MountItem, len(lim.Mounts))
		for i, m := range lim.Mounts {
			mounts[i] = execw5.MountItem{
				Kind:    boundedExecStr(m.Kind, 32),
				Access:  boundedExecStr(m.Access, 32),
				PathLen: int64(len(m.Path)),
				Path:    boundedExecStr(m.Path, 1025),
			}
		}
	}

	prepList := func(xs []string, match func(string) bool) (bool, []string) {
		if xs == nil || len(xs) > maxListEntries {
			return false, nil
		}
		valid := true
		out := make([]string, len(xs))
		for i, x := range xs {
			if !match(x) {
				valid = false
			}
			out[i] = boundedExecStr(x, 256)
		}
		return valid, out
	}

	toolsValid, tools := prepList(lim.Tools, wire.Identifier.MatchString)
	regionsValid, regions := prepList(lim.Regions, wire.Identifier.MatchString)
	envValid, envs := prepList(lim.EnvAllowlist, wire.EnvName.MatchString)

	return execw5.GrantLimitsSpec{
		PosNumsOk:     posOK,
		SpendOk:       spendOK,
		Egress:        boundedExecStr(lim.Egress, 32),
		ModelsNonnil:  lim.Models != nil,
		ModelsCount:   int64(len(lim.Models)),
		Models:        models,
		MountsNonnil:  lim.Mounts != nil,
		MountsCount:   int64(len(lim.Mounts)),
		Mounts:        mounts,
		ToolsNonnil:   lim.Tools != nil,
		ToolsCount:    int64(len(lim.Tools)),
		ToolsValid:    toolsValid,
		Tools:         tools,
		RegionsNonnil: lim.Regions != nil,
		RegionsCount:  int64(len(lim.Regions)),
		RegionsValid:  regionsValid,
		Regions:       regions,
		EnvNonnil:     lim.EnvAllowlist != nil,
		EnvCount:      int64(len(lim.EnvAllowlist)),
		EnvValid:      envValid,
		EnvAllowlist:  envs,
	}
}

// ValidateGrant enforces the strict Phase 2 wire and least-privilege constraints
// on an ExecutionGrant structure.
func ValidateGrant(g ExecutionGrant) error {
	idsValid := true
	for _, s := range []string{g.Attempt.Goal, g.Attempt.Protocol, g.Attempt.Task, g.Attempt.Worker, g.Attempt.Request, g.Reservation.ID, g.Reservation.Machine, g.Host} {
		if !wire.Identifier.MatchString(s) {
			idsValid = false
			break
		}
	}
	_, genOK := wire.Number(g.Attempt.Generation)
	leaseVal, leaseOK := wire.Number(g.Attempt.LeaseUntilHeight)
	digestsValid := wire.Digest.MatchString(g.AgreementDigest) && wire.Digest.MatchString(g.Reservation.GrantsSHA256) && wire.Digest.MatchString(g.ProfileDigest) && wire.Digest.MatchString(g.Observer)
	revVal, revOK := wire.Number(g.Revision)
	fenceVal, fenceOK := wire.Number(g.Reservation.Fence)
	nb, nbOK := wire.Time(g.NotBefore)
	exp, expOK := wire.Time(g.Expires)

	var reqs []string
	if len(g.Required) <= 12 {
		reqs = make([]string, len(g.Required))
		for i, r := range g.Required {
			reqs[i] = boundedExecStr(r, 64)
		}
	}
	dec, err := execw5.TryValidateGrant(execw5.GrantSpec{
		SchemaEq:      g.Schema == GrantSchema,
		IdsValid:      idsValid,
		GenOk:         genOK,
		LeaseOk:       leaseOK,
		LeaseVal:      leaseVal,
		DigestsValid:  digestsValid,
		RevOk:         revOK,
		RevVal:        revVal,
		FenceOk:       fenceOK,
		FenceVal:      fenceVal,
		SessionOk:     wire.SessionID.MatchString(g.Session),
		NbOk:          nbOK,
		ExpOk:         expOK,
		NbSec:         nb.Unix(),
		NbNsec:        int64(nb.Nanosecond()),
		ExpSec:        exp.Unix(),
		ExpNsec:       int64(exp.Nanosecond()),
		Limits:        buildLimitsSpec(g.Limits),
		RequiredCount: int64(len(g.Required)),
		Required:      reqs,
	})
	return mapExecErr(dec, err, contract.CodeMalformed, "grant")
}

// CheckGrant performs live admission preflight on a signed ExecutionGrant
// against an independently reconstructed Expected projection, current trust
// snapshot, wall clock, and current ledger height. It is not a launch token.
func (v *StandardVerifier) CheckGrant(input Input, view trust.Snapshot, want Expected, now time.Time, height uint64) (ExecutionGrant, error) {
	var zero ExecutionGrant
	preDec, preErr := execw5.TryCheckGrantPre(
		view != nil,
		now.IsZero(),
		view != nil && want.Domain == view.Domain(),
		int64(want.MaxAge),
		wire.Identifier.MatchString(want.Issuer),
		len(input.Manifest) != 0,
	)
	if eerr := mapExecErr(preDec, preErr, contract.CodeUntrusted, "expected"); eerr != nil {
		return zero, eerr
	}
	if err := ValidateGrant(want.Grant); err != nil {
		return zero, err
	}
	leaseUntil, _ := wire.Number(want.Grant.Attempt.LeaseUntilHeight)
	notBefore, _ := wire.Time(want.Grant.NotBefore)
	expires, _ := wire.Time(want.Grant.Expires)
	winDec, winErr := execw5.TryCheckGrantWindow(
		want.Grant.Host == want.Issuer,
		height,
		leaseUntil,
		now.Unix(), int64(now.Nanosecond()),
		notBefore.Unix(), int64(notBefore.Nanosecond()),
		expires.Unix(), int64(expires.Nanosecond()),
	)
	if eerr := mapExecErr(winDec, winErr, contract.CodeOutsideGrant, "window"); eerr != nil {
		return zero, eerr
	}
	codec := v.codec
	if codec == nil {
		codec = attest.NewCodec()
	}
	gv, err := codec.Verify(input.Packet, bytes.NewReader(input.Body), nil, view, attest.Expect{
		Domain:    want.Domain,
		Principal: want.Issuer,
		Role:      "grant_issuer",
		Scope:     want.Scope,
		Audience:  want.Audience,
		Kind:      GrantSchema,
		Subject:   want.Grant.Session,
		Attempt:   &want.Grant.Attempt,
		MaxBytes:  wire.BodyLimit,
		MaxAge:    want.MaxAge,
	}, now)
	if err != nil {
		return zero, err
	}
	if gv.Body.Expires != want.Grant.Expires {
		return zero, wire.Fail(contract.CodeWrongContext, "grant_expires")
	}
	var actual ExecutionGrant
	if err := wire.Decode(input.Body, wire.BodyLimit, &actual); err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(actual, want.Grant) {
		return zero, wire.Fail(contract.CodeWrongContext, "grant")
	}
	return actual, nil
}

// ReviewRun verifies both the signed ExecutionGrant and SandboxAttestation
// under current trust, enforces all control/manifest/timing bindings, runs
// trusted local Checks, and returns Review only for complete conforming runs.
func (v *StandardVerifier) ReviewRun(grant, receipt Input, view trust.Snapshot, want Expected, manifest contract.Ref, checks Checks, now time.Time) (Review, error) {
	var zero Review
	preDec, preErr := execw5.TryReviewRunPre(
		checks != nil,
		view != nil,
		now.IsZero(),
		view != nil && want.Domain == view.Domain(),
		int64(want.MaxAge),
		wire.Identifier.MatchString(want.Issuer),
		len(grant.Manifest) == 0,
		len(receipt.Manifest) == 0,
	)
	if eerr := mapExecErr(preDec, preErr, contract.CodeUntrusted, "review"); eerr != nil {
		return zero, eerr
	}
	g := want.Grant
	if err := ValidateGrant(g); err != nil {
		return zero, err
	}
	if g.Host == want.Issuer {
		return zero, wire.Fail(contract.CodeWrongContext, "issuer_host")
	}
	codec := v.codec
	if codec == nil {
		codec = attest.NewCodec()
	}
	gv, err := codec.Verify(grant.Packet, bytes.NewReader(grant.Body), nil, view, attest.Expect{
		Domain:    want.Domain,
		Principal: want.Issuer,
		Role:      "grant_issuer",
		Scope:     want.Scope,
		Audience:  want.Audience,
		Kind:      GrantSchema,
		Subject:   g.Session,
		Attempt:   &g.Attempt,
		MaxBytes:  wire.BodyLimit,
		MaxAge:    want.MaxAge,
	}, now)
	if err != nil {
		return zero, err
	}
	if gv.Body.Expires != g.Expires {
		return zero, wire.Fail(contract.CodeWrongContext, "grant_expires")
	}
	var actualGrant ExecutionGrant
	if err := wire.Decode(grant.Body, wire.BodyLimit, &actualGrant); err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(actualGrant, g) {
		return zero, wire.Fail(contract.CodeWrongContext, "grant")
	}
	rv, err := codec.Verify(receipt.Packet, bytes.NewReader(receipt.Body), bytes.NewReader(receipt.Manifest), view, attest.Expect{
		Domain:    want.Domain,
		Principal: g.Host,
		Role:      "host_attester",
		Scope:     want.Scope,
		Audience:  want.Audience,
		Kind:      ReceiptSchema,
		Subject:   g.Session,
		Attempt:   &g.Attempt,
		Manifest:  &manifest,
		MaxBytes:  wire.BodyLimit,
		MaxAge:    want.MaxAge,
	}, now)
	if err != nil {
		return zero, err
	}
	var r SandboxAttestation
	if err := wire.Decode(receipt.Body, wire.BodyLimit, &r); err != nil {
		return zero, err
	}
	var m nex.EvidenceManifest
	if err := wire.Decode(receipt.Manifest, 1<<20, &m); err != nil {
		return zero, err
	}
	grantMatched := false
	for _, in := range m.Inputs {
		if in.Name == "execution_grant" {
			grantMatched = in.Ref.Digest == r.GrantSHA256 && in.Ref.Size == uint64(len(grant.Body)) && in.Ref.MediaType == "application/json"
		}
	}
	ended, endedOK := wire.Time(r.Ended)
	bindDec, bindErr := execw5.TryReviewRunBindings(
		gv.SignerID == rv.SignerID,
		gv.CheckedAt == rv.CheckedAt,
		r.Schema == ReceiptSchema,
		r.GrantID == gv.PacketID && r.GrantSHA256 == wire.Hash(grant.Body) && r.Host == g.Host && r.Session == g.Session && r.Attempt == g.Attempt,
		r.Reservation.Fence == g.Reservation.Fence,
		r.Reservation == g.Reservation,
		grantMatched,
		endedOK,
		endedOK && rv.SignedAt.Before(ended),
	)
	if eerr := mapExecErr(bindDec, bindErr, contract.CodeWrongContext, "receipt_binding"); eerr != nil {
		return zero, eerr
	}
	ctrlLimit := min(len(r.Controls), 16)
	ctrlItems := make([]execw5.ControlCheckItem, ctrlLimit)
	for i := 0; i < ctrlLimit; i++ {
		c := r.Controls[i]
		var pDigestOK, pSizeOK bool
		var pSize uint64
		var pMedia string
		if c.Proof != nil {
			pDigestOK = wire.Digest.MatchString(c.Proof.SHA256)
			pSize, pSizeOK = wire.Number(c.Proof.Size)
			pMedia = boundedExecStr(c.Proof.MediaType, 32)
		}
		ctrlItems[i] = execw5.ControlCheckItem{
			Name:           boundedExecStr(c.Name, 64),
			State:          boundedExecStr(c.State, 32),
			HasProof:       c.Proof != nil,
			ProofDigestOk:  pDigestOK,
			ProofSizeOk:    pSizeOK,
			ProofSize:      pSize,
			ProofMediaType: pMedia,
		}
	}
	if len(r.Controls) > 16 {
		// Force mismatch against <= 12 required controls without trapping Seq<..., 0, 16>.
		ctrlItems = ctrlItems[:15]
	}
	cDec, cErr := execw5.TryReviewRunControlsShape(ctrlItems, g.Required)
	if eerr := mapExecErr(cDec, cErr, contract.CodeControlMismatch, "controls"); eerr != nil {
		return zero, eerr
	}
	notBefore, _ := wire.Time(g.NotBefore)
	expires, _ := wire.Time(g.Expires)
	timeoutSec, _ := wire.Number(g.Limits.TimeoutSeconds)
	started, startedOK := wire.Time(r.Started)
	var resMatched bool
	if r.Result != nil {
		resSize, resOK := wire.Number(r.Result.Size)
		for _, out := range m.Outputs {
			if out.Name == "result" {
				resMatched = resOK && out.Ref.Digest == r.Result.SHA256 && out.Ref.Size == resSize && out.Ref.MediaType == r.Result.MediaType
			}
		}
	}
	outDec, outErr := execw5.TryReviewRunOutcomeEval(execw5.ReviewOutcomeInput{
		Outcome:       boundedExecStr(r.Outcome, 32),
		StartedEmpty:  r.Started == "",
		StartedOk:     startedOK,
		StartedSec:    started.Unix(),
		StartedNsec:   int64(started.Nanosecond()),
		EndedSec:      ended.Unix(),
		EndedNsec:     int64(ended.Nanosecond()),
		NotBeforeSec:  notBefore.Unix(),
		NotBeforeNsec: int64(notBefore.Nanosecond()),
		ExpiresSec:    expires.Unix(),
		ExpiresNsec:   int64(expires.Nanosecond()),
		TimeoutSec:    timeoutSec,
		MaxTimeoutSec: uint64(math.MaxInt64 / int64(time.Second)),
		HasResult:     r.Result != nil,
		JournalHeadOk: wire.Digest.MatchString(r.JournalHead),
		ResultMatched: resMatched,
	}, ctrlItems)
	if eerr := mapExecErr(outDec, outErr, contract.CodeIncomplete, "outcome"); eerr != nil {
		return zero, eerr
	}
	for _, c := range r.Controls {
		if c.State == "applied" {
			if err := checks.Control(g, r, c); err != nil {
				return zero, err
			}
		}
	}
	if err := checks.Journal(g, r); err != nil {
		return zero, err
	}
	if err := checks.Result(g, r); err != nil {
		return zero, err
	}
	return Review{
		GrantID:   gv.PacketID,
		ReceiptID: rv.PacketID,
		Outcome:   r.Outcome,
		CheckedAt: rv.CheckedAt,
	}, nil
}

// VerifyObservation validates a detached nexum/control-observation/v1 record
// against expected grant/session/control bindings, an explicit adapter allowlist,
// and the execution time interval [from, until].
func VerifyObservation(raw []byte, wantGrantID, wantSession, wantName string, allowedAdapters []string, from, until time.Time, maxEvidenceBytes uint64) (Observation, error) {
	var zero Observation
	preSpec := execw5.ObservationSpec{
		WantGrantOk:     wire.Digest.MatchString(wantGrantID),
		WantSessionOk:   wire.SessionID.MatchString(wantSession),
		WantNameKnown:   knownControl(wantName),
		AllowedLen:      int64(len(allowedAdapters)),
		FromZero:        from.IsZero(),
		UntilZero:       until.IsZero(),
		UntilBeforeFrom: until.Before(from),
		MaxEvBytes:      maxEvidenceBytes,
	}
	if preDec, preErr := execw5.TryVerifyObservationPre(preSpec); preErr != nil || !preDec.Ok {
		return zero, mapExecErr(preDec, preErr, contract.CodeUntrusted, "observation_expect")
	}
	var obs Observation
	if err := wire.Decode(raw, wire.BodyLimit, &obs); err != nil {
		return zero, err
	}
	at, atOK := wire.Time(obs.ObservedAt)
	evSize, evSizeOK := wire.Number(obs.Evidence.Size)
	bodyDec, bodyErr := execw5.TryVerifyObservationBody(execw5.ObservationSpec{
		MaxEvBytes:     maxEvidenceBytes,
		SchemaEq:       obs.Schema == ObservationSchema,
		BindingsEq:     obs.GrantID == wantGrantID && obs.Session == wantSession && obs.Name == wantName,
		AdapterOk:      wire.Identifier.MatchString(obs.Adapter),
		AdapterAllowed: slices.Contains(allowedAdapters, obs.Adapter),
		AtOk:           atOK,
		AtSec:          at.Unix(),
		AtNsec:         int64(at.Nanosecond()),
		FromSec:        from.Unix(),
		FromNsec:       int64(from.Nanosecond()),
		UntilSec:       until.Unix(),
		UntilNsec:      int64(until.Nanosecond()),
		EvDigestOk:     wire.Digest.MatchString(obs.Evidence.SHA256),
		EvSizeOk:       evSizeOK,
		EvSize:         evSize,
		EvMediaEmpty:   obs.Evidence.MediaType == "",
	})
	if eerr := mapExecErr(bodyDec, bodyErr, contract.CodeMalformed, "observation"); eerr != nil {
		return zero, eerr
	}
	return obs, nil
}
