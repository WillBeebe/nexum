package execution_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/execution"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

func execID(t *testing.T, label string) nex.Identity {
	t.Helper()
	sig := sha256.Sum256([]byte("TEST EXEC ONLY: sign " + label))
	enc := sha256.Sum256([]byte("TEST EXEC ONLY: enc " + label))
	enc[0] &= 248
	enc[31] &= 127
	enc[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(enc[:])
	if err != nil {
		t.Fatal(err)
	}
	return nex.Identity{Signing: ed25519.NewKeyFromSeed(sig[:]), Encryption: priv.Bytes()}
}

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func jsonRef(b []byte) contract.Ref {
	return contract.Ref{SHA256: shaHex(b), Size: strconv.Itoa(len(b)), MediaType: "application/json"}
}

func assertCode(t *testing.T, err error, want string) {
	t.Helper()
	var fail *contract.Failure
	if !errors.As(err, &fail) || fail.Code != want {
		t.Fatalf("got err=%v want code %s", err, want)
	}
}

type stubChecks struct {
	controlCalls int
	journalCalls int
	resultCalls  int
	controlErr   error
}

func (s *stubChecks) Control(execution.ExecutionGrant, execution.SandboxAttestation, execution.Control) error {
	s.controlCalls++
	return s.controlErr
}
func (s *stubChecks) Journal(execution.ExecutionGrant, execution.SandboxAttestation) error {
	s.journalCalls++
	return nil
}
func (s *stubChecks) Result(execution.ExecutionGrant, execution.SandboxAttestation) error {
	s.resultCalls++
	return nil
}

type runEnv struct {
	snap       trust.Snapshot
	issuer     contract.Signer
	host       contract.Signer
	want       execution.Expected
	grantIn    execution.Input
	grantID    string
	now        time.Time
	notBefore  time.Time
	expires    time.Time
	required   []string
	resultBody []byte
}

func setupRun(t *testing.T) *runEnv {
	t.Helper()
	ctx := context.Background()
	store, err := trust.NewFileKeyLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, _ := contract.NewLocalSigner(execID(t, "root"))
	rootPub, _ := rootSigner.Public()
	issuerSigner, _ := contract.NewLocalSigner(execID(t, "issuer"))
	issuerPub, _ := issuerSigner.Public()
	hostSigner, _ := contract.NewLocalSigner(execID(t, "host"))
	hostPub, _ := hostSigner.Public()
	obsPub, _ := execID(t, "observer").Public()

	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)
	t2 := t0.Add(2 * time.Minute)
	tNotBefore := t0.Add(5 * time.Minute)
	tNow := t0.Add(6 * time.Minute)
	tExpires := t0.Add(20 * time.Minute)
	tLogExp := t0.Add(time.Hour)

	const domain = "lab.example"
	e1, err := store.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "1", Previous: shaHex(nil), Op: "delegate",
		Next: &trust.Delegation{Principal: "issuer", Role: "grant_issuer", Scope: "repo:demo", Key: issuerPub, NotBefore: t1.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano)},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := e1.TryPacketHash()
	e2, err := store.Append(ctx, rootSigner, trust.Event{
		Schema: trust.EventSchema, Domain: domain, Sequence: "2", Previous: h1, Op: "delegate",
		Next: &trust.Delegation{Principal: "host-a", Role: "host_attester", Scope: "repo:demo", Key: hostPub, NotBefore: t2.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano)},
	}, t2)
	if err != nil {
		t.Fatal(err)
	}
	h2Hash, _ := e2.TryPacketHash()
	head := trust.Head{Sequence: "2", Hash: h2Hash}
	cp, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: head, Expires: tLogExp.Format(time.RFC3339Nano),
	}, t2)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := trust.BuildBundle([]nex.SignedPacket{e1, e2}, cp)
	if err != nil {
		t.Fatal(err)
	}
	anchor := trust.Anchor{Root: rootPub, Domain: domain, Floor: head, MaxAge: 2 * time.Hour}
	snap, err := trust.ReplayPinned(bundle, anchor, tNow)
	if err != nil {
		t.Fatal(err)
	}

	required := []string{"budget", "cpu", "egress", "environment", "files", "memory", "models", "mounts", "observer", "region", "timeout", "tools"}
	attempt := contract.Attempt{Goal: "g1", Protocol: "p1", Task: "t1", Worker: "w1", Request: "r1", Generation: "3", LeaseUntilHeight: "100"}
	g := execution.ExecutionGrant{
		Schema:          execution.GrantSchema,
		Attempt:         attempt,
		AgreementDigest: shaHex([]byte("agreement")),
		Revision:        "1",
		Reservation:     execution.Reservation{ID: "res1", Fence: "7", Machine: "m1", GrantsSHA256: shaHex([]byte("grants"))},
		ProfileDigest:   shaHex([]byte("profile")),
		Host:            "host-a",
		Session:         "abcdef0123456789abcdef0123456789",
		Observer:        hex.EncodeToString(obsPub.Signing),
		NotBefore:       tNotBefore.Format(time.RFC3339Nano),
		Expires:         tExpires.Format(time.RFC3339Nano),
		Limits: execution.Limits{
			CPUMilli: "1000", MemoryBytes: "1073741824", TimeoutSeconds: "300", MaxOpenFiles: "128",
			ComputeCredits: "10", SpendUSDMicros: "0",
			Models:       []execution.Model{},
			Mounts:       []execution.Mount{{Kind: "directory", Path: "out", Access: "read_write"}, {Kind: "file", Path: "src/in.json", Access: "read"}},
			Tools:        []string{"go"},
			Regions:      []string{"us"},
			EnvAllowlist: []string{"LANG"},
			Egress:       "deny",
		},
		Required: required,
	}
	gBody, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	codec := attest.NewCodec()
	gPkt, err := codec.Sign(ctx, issuerSigner, snap, attest.Attestation{
		Schema: attest.Schema, Domain: domain, Head: head, Principal: "issuer", Role: "grant_issuer", Scope: "repo:demo",
		Audience: "exec.example", Kind: execution.GrantSchema, Subject: g.Session, Attempt: &g.Attempt,
		Payload: jsonRef(gBody), Expires: g.Expires,
	}, tNow)
	if err != nil {
		t.Fatal(err)
	}
	gPktRaw, _ := json.Marshal(gPkt)
	gid, _ := gPkt.TryPacketHash()
	return &runEnv{
		snap:       snap,
		issuer:     issuerSigner,
		host:       hostSigner,
		want:       execution.Expected{Domain: domain, Scope: "repo:demo", Audience: "exec.example", Issuer: "issuer", Grant: g, MaxAge: 10 * time.Minute},
		grantIn:    execution.Input{Packet: gPktRaw, Body: gBody},
		grantID:    gid,
		now:        tNow,
		notBefore:  tNotBefore,
		expires:    tExpires,
		required:   required,
		resultBody: []byte(`{"status":"ok"}`),
	}
}

func (e *runEnv) signReceipt(t *testing.T, r execution.SandboxAttestation, includeResult bool, signAt time.Time) (execution.Input, contract.Ref) {
	t.Helper()
	m := nex.EvidenceManifest{
		Inputs:     []nex.NamedArtifact{{Name: "execution_grant", Ref: nex.ArtifactRef{Digest: shaHex(e.grantIn.Body), Size: uint64(len(e.grantIn.Body)), MediaType: "application/json"}}},
		Outputs:    []nex.NamedArtifact{},
		MethodHash: shaHex([]byte("method")),
		Claims:     []string{},
	}
	if includeResult {
		m.Outputs = append(m.Outputs, nex.NamedArtifact{Name: "result", Ref: nex.ArtifactRef{Digest: shaHex(e.resultBody), Size: uint64(len(e.resultBody)), MediaType: "application/json"}})
	}
	mRaw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	mRef := jsonRef(mRaw)
	rBody, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	pkt, err := attest.NewCodec().Sign(context.Background(), e.host, e.snap, attest.Attestation{
		Schema: attest.Schema, Domain: e.want.Domain, Head: e.snap.Head(), Principal: e.want.Grant.Host, Role: "host_attester", Scope: e.want.Scope,
		Audience: e.want.Audience, Kind: execution.ReceiptSchema, Subject: e.want.Grant.Session, Attempt: &e.want.Grant.Attempt,
		Payload: jsonRef(rBody), Manifest: &mRef, Expires: e.expires.Add(10 * time.Minute).Format(time.RFC3339Nano),
	}, signAt)
	if err != nil {
		t.Fatal(err)
	}
	pktRaw, _ := json.Marshal(pkt)
	return execution.Input{Packet: pktRaw, Body: rBody, Manifest: mRaw}, mRef
}

func TestCheckGrantAndReviewRun(t *testing.T) {
	env := setupRun(t)
	v := execution.NewVerifier()

	// CheckGrant succeeds within window and height.
	got, err := v.CheckGrant(env.grantIn, env.snap, env.want, env.now, 99)
	if err != nil || got.Session != env.want.Grant.Session {
		t.Fatalf("CheckGrant failed: %+v err=%v", got, err)
	}
	// Height >= LeaseUntilHeight rejected as stale_lease.
	_, err = v.CheckGrant(env.grantIn, env.snap, env.want, env.now, 100)
	assertCode(t, err, contract.CodeStaleLease)
	// Before NotBefore rejected as outside_grant.
	_, err = v.CheckGrant(env.grantIn, env.snap, env.want, env.notBefore.Add(-time.Second), 50)
	assertCode(t, err, contract.CodeOutsideGrant)
	// At Expires rejected as expired.
	_, err = v.CheckGrant(env.grantIn, env.snap, env.want, env.expires, 50)
	assertCode(t, err, contract.CodeExpired)

	// Build a complete, conforming receipt with proofs on every required control.
	tStart := env.now.Add(10 * time.Second)
	tEnd := env.now.Add(30 * time.Second)
	tSign := env.now.Add(35 * time.Second)
	obsProof := jsonRef([]byte(`{"obs":true}`))
	resRef := jsonRef(env.resultBody)
	controls := make([]execution.Control, 0, len(env.required))
	for _, name := range env.required {
		p := obsProof
		controls = append(controls, execution.Control{Name: name, State: "applied", Proof: &p})
	}
	complete := execution.SandboxAttestation{
		Schema:      execution.ReceiptSchema,
		GrantID:     env.grantID,
		GrantSHA256: shaHex(env.grantIn.Body),
		Attempt:     env.want.Grant.Attempt,
		Reservation: env.want.Grant.Reservation,
		Host:        env.want.Grant.Host,
		Session:     env.want.Grant.Session,
		Started:     tStart.Format(time.RFC3339Nano),
		Ended:       tEnd.Format(time.RFC3339Nano),
		Outcome:     "complete",
		Controls:    controls,
		JournalHead: shaHex([]byte("journal-head")),
		Result:      &resRef,
	}
	rcptIn, mRef := env.signReceipt(t, complete, true, tSign)
	checks := &stubChecks{}
	rev, err := v.ReviewRun(env.grantIn, rcptIn, env.snap, env.want, mRef, checks, tSign.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if rev.Outcome != "complete" || rev.GrantID != env.grantID || checks.controlCalls != len(env.required) || checks.journalCalls != 1 || checks.resultCalls != 1 {
		t.Fatalf("unexpected review result: %+v checks=%+v", rev, checks)
	}

	// Denied run must never pass ReviewRun.
	denied := complete
	denied.Outcome = "denied"
	denied.Started = ""
	denied.Result = nil
	denied.Controls = make([]execution.Control, len(env.required))
	for i, name := range env.required {
		denied.Controls[i] = execution.Control{Name: name, State: "untested"}
	}
	deniedIn, deniedMRef := env.signReceipt(t, denied, false, tSign)
	_, err = v.ReviewRun(env.grantIn, deniedIn, env.snap, env.want, deniedMRef, &stubChecks{}, tSign.Add(5*time.Second))
	assertCode(t, err, contract.CodeIncomplete)

	// Complete run with one unsupported control must fail with unsupported_control.
	unsup := complete
	unsup.Controls = append([]execution.Control(nil), complete.Controls...)
	unsup.Controls[0] = execution.Control{Name: env.required[0], State: "unsupported"}
	unsupIn, unsupMRef := env.signReceipt(t, unsup, true, tSign)
	_, err = v.ReviewRun(env.grantIn, unsupIn, env.snap, env.want, unsupMRef, &stubChecks{}, tSign.Add(5*time.Second))
	assertCode(t, err, contract.CodeUnsupportedControl)

	// Stale fence must fail with stale_fence.
	stale := complete
	stale.Reservation.Fence = "8"
	staleIn, staleMRef := env.signReceipt(t, stale, true, tSign)
	_, err = v.ReviewRun(env.grantIn, staleIn, env.snap, env.want, staleMRef, &stubChecks{}, tSign.Add(5*time.Second))
	assertCode(t, err, contract.CodeStaleFence)

	// Exceeding timeout must fail with outside_grant.
	slow := complete
	slow.Ended = tStart.Add(301 * time.Second).Format(time.RFC3339Nano)
	slowSign := tStart.Add(305 * time.Second)
	slowIn, slowMRef := env.signReceipt(t, slow, true, slowSign)
	_, err = v.ReviewRun(env.grantIn, slowIn, env.snap, env.want, slowMRef, &stubChecks{}, slowSign.Add(5*time.Second))
	assertCode(t, err, contract.CodeOutsideGrant)
}

func TestValidateGrantMountOverlapsAndTraversal(t *testing.T) {
	env := setupRun(t)
	badMounts := [][]execution.Mount{
		{{Kind: "directory", Path: "/etc", Access: "read"}},
		{{Kind: "directory", Path: "../escape", Access: "read"}},
		{{Kind: "directory", Path: "a/./b", Access: "read"}},
		// "a-b" sorts between "a" and "a/c" because '-' (45) < '/' (47).
		{{Kind: "directory", Path: "a", Access: "read"}, {Kind: "directory", Path: "a-b", Access: "read"}, {Kind: "file", Path: "a/c", Access: "read"}},
	}
	for i, ms := range badMounts {
		g := env.want.Grant
		g.Limits.Mounts = ms
		assertCode(t, execution.ValidateGrant(g), contract.CodeMalformed)
		_ = i
	}
}

func TestVerifyObservation(t *testing.T) {
	from := time.Date(2026, 12, 20, 12, 5, 0, 0, time.UTC)
	until := from.Add(5 * time.Minute)
	gid := shaHex([]byte("grant"))
	sess := "abcdef0123456789abcdef0123456789"
	ev := contract.Ref{SHA256: shaHex([]byte("cgroup")), Size: "42", MediaType: "application/json"}
	obs := execution.Observation{
		Schema:     execution.ObservationSchema,
		GrantID:    gid,
		Session:    sess,
		Name:       "cpu",
		Adapter:    "linux-cgroup-v2",
		ObservedAt: from.Add(time.Minute).Format(time.RFC3339Nano),
		Evidence:   ev,
	}
	raw, _ := json.Marshal(obs)
	got, err := execution.VerifyObservation(raw, gid, sess, "cpu", []string{"linux-cgroup-v2"}, from, until, 1<<20)
	if err != nil || got.Adapter != "linux-cgroup-v2" {
		t.Fatalf("valid observation failed: %+v err=%v", got, err)
	}
	_, err = execution.VerifyObservation(raw, gid, sess, "cpu", []string{"other-adapter"}, from, until, 1<<20)
	assertCode(t, err, contract.CodeUntrusted)
	_, err = execution.VerifyObservation(raw, gid, sess, "cpu", []string{"linux-cgroup-v2"}, from.Add(2*time.Minute), until, 1<<20)
	assertCode(t, err, contract.CodeOutsideGrant)
}
