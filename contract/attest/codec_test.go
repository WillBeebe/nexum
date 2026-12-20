package attest_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

func testID(t *testing.T, label string) nex.Identity {
	t.Helper()
	sig := sha256.Sum256([]byte("TEST ATTEST ONLY: sign " + label))
	enc := sha256.Sum256([]byte("TEST ATTEST ONLY: enc " + label))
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

func TestStandardCodecSignVerifyAndBracketedHistory(t *testing.T) {
	ctx := context.Background()
	store, err := trust.NewFileKeyLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, _ := contract.NewLocalSigner(testID(t, "root"))
	rootPub, _ := rootSigner.Public()
	rep1Signer, _ := contract.NewLocalSigner(testID(t, "rep1"))
	rep1Pub, _ := rep1Signer.Public()
	rep2Signer, _ := contract.NewLocalSigner(testID(t, "rep2"))
	rep2Pub, _ := rep2Signer.Public()

	t1 := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	tSign := time.Date(2026, 12, 20, 12, 2, 15, 0, time.UTC)
	tRotate := time.Date(2026, 12, 20, 12, 4, 0, 0, time.UTC)
	tExp := time.Date(2026, 12, 20, 12, 10, 0, 0, time.UTC)
	tLogExp := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)

	const domain = "lab.example"
	e1, err := store.Append(ctx, rootSigner, trust.Event{
		Schema:   trust.EventSchema,
		Domain:   domain,
		Sequence: "1",
		Previous: shaHex(nil),
		Op:       "delegate",
		Next: &trust.Delegation{
			Principal: "speculum", Role: "reporter", Scope: "repo:demo",
			Key: rep1Pub, NotBefore: t1.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	h1 := trust.Head{Sequence: "1", Hash: mustPacketHash(t, e1)}
	cp1, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h1, Expires: tLogExp.Format(time.RFC3339Nano),
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.BuildBundle([]nex.SignedPacket{e1}, cp1)
	if err != nil {
		t.Fatal(err)
	}
	anchor1 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h1, MaxAge: 2 * time.Hour}
	snap1, err := trust.ReplayPinned(b1, anchor1, tSign)
	if err != nil {
		t.Fatal(err)
	}

	codec := attest.NewCodec()
	payload := []byte(`{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"ok","result":{}}`)
	body := attest.Attestation{
		Schema:    attest.Schema,
		Domain:    domain,
		Head:      h1,
		Principal: "speculum",
		Role:      "reporter",
		Scope:     "repo:demo",
		Audience:  "review.example",
		Kind:      "agent-report/v1",
		Subject:   "speculum",
		Payload:   jsonRef(payload),
		Expires:   tExp.Format(time.RFC3339Nano),
	}

	// Unauthorized signer (rep2 not delegated at h1) is refused before signing.
	_, err = codec.Sign(ctx, rep2Signer, snap1, body, tSign)
	assertCode(t, err, contract.CodeUntrusted)

	// Sign live report with rep1.
	pkt, err := codec.Sign(ctx, rep1Signer, snap1, body, tSign)
	if err != nil {
		t.Fatal(err)
	}
	rawPkt, err := json.Marshal(pkt)
	if err != nil {
		t.Fatal(err)
	}
	want := attest.Expect{
		Domain: domain, Principal: "speculum", Role: "reporter", Scope: "repo:demo",
		Audience: "review.example", Kind: "agent-report/v1", Subject: "speculum",
		MaxBytes: 1 << 20, MaxAge: 5 * time.Minute,
	}

	// Verify live succeeds.
	v, err := codec.Verify(rawPkt, bytes.NewReader(payload), nil, snap1, want, tSign.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if v.SignerID != rep1Pub.ID() || v.CheckedAt != h1 || !v.SignedAt.Equal(tSign) {
		t.Fatalf("unexpected verified metadata: %+v", v)
	}

	// Live verification rejections.
	_, err = codec.Verify(rawPkt, bytes.NewReader(append(bytes.Clone(payload), ' ')), nil, snap1, want, tSign.Add(30*time.Second))
	assertCode(t, err, contract.CodeDigestMismatch)

	tight := want
	tight.MaxBytes = 10
	_, err = codec.Verify(rawPkt, bytes.NewReader(payload), nil, snap1, tight, tSign.Add(30*time.Second))
	assertCode(t, err, contract.CodeLimit)

	_, err = codec.Verify(rawPkt, bytes.NewReader(payload), bytes.NewReader([]byte("{}")), snap1, want, tSign.Add(30*time.Second))
	assertCode(t, err, contract.CodeWrongContext)

	_, err = codec.Verify(rawPkt, bytes.NewReader(payload), nil, snap1, want, tSign.Add(6*time.Minute))
	assertCode(t, err, contract.CodeExpired)

	wrongAud := want
	wrongAud.Audience = "other.example"
	_, err = codec.Verify(rawPkt, bytes.NewReader(payload), nil, snap1, wrongAud, tSign.Add(30*time.Second))
	assertCode(t, err, contract.CodeWrongContext)

	// SignBracketed produces historical evidence that survives routine rotation.
	tStart := tSign.Add(-5 * time.Second)
	tEnd := tSign.Add(5 * time.Second)
	clockNow := tStart
	policy := attest.TimePolicy{
		Schema:     attest.TimePolicySchema,
		FariSHA256: attest.PolicySHA256,
		Quorum:     "2",
		MaxSpanMS:  "30000",
	}
	var authorities []attest.TimeAuthority
	for i := 1; i <= 3; i++ {
		name := "clock-" + strconv.Itoa(i)
		s, _ := contract.NewLocalSigner(testID(t, name))
		pub, _ := s.Public()
		policy.Authorities = append(policy.Authorities, attest.Authority{
			Operator: name, Key: pub,
			From:    t1.Format(time.RFC3339Nano),
			Until:   tExp.Format(time.RFC3339Nano),
			ErrorMS: "250",
		})
		if i <= 2 {
			authorities = append(authorities, attest.TimeService{
				Signer: s,
				Clock:  func() (time.Time, error) { return clockNow, nil },
			})
		}
	}
	slices.SortFunc(policy.Authorities, func(a, b attest.Authority) int {
		return strings.Compare(a.Key.ID(), b.Key.ID())
	})
	// Advance clock between Begin and Finish via a phase-switching wrapper.
	beginDone := 0
	var wrapped []attest.TimeAuthority
	for _, a := range authorities {
		auth := a
		wrapped = append(wrapped, phaseAuth{
			begin: func(ctx context.Context, prof, intent string) (nex.SignedPacket, error) {
				clockNow = tStart
				beginDone++
				return auth.Begin(ctx, prof, intent)
			},
			finish: func(ctx context.Context, ch nex.SignedPacket, raw []byte) (nex.SignedPacket, error) {
				clockNow = tEnd
				return auth.Finish(ctx, ch, raw)
			},
		})
	}
	bracketedPkt, proof, err := attest.SignBracketed(ctx, codec, rep1Signer, snap1, body, policy, wrapped, tSign)
	if err != nil {
		t.Fatal(err)
	}
	rawBracketed, _ := json.Marshal(bracketedPkt)
	rawProof, _ := json.Marshal(proof)

	// Rotate rep1 -> rep2 at tRotate, then review at 12:30 (past both rotation and report expiry).
	e2, err := store.Append(ctx, rootSigner, trust.Event{
		Schema:   trust.EventSchema,
		Domain:   domain,
		Sequence: "2",
		Previous: h1.Hash,
		Op:       "rotate",
		Target:   rep1Pub.ID(),
		Next: &trust.Delegation{
			Principal: "speculum", Role: "reporter", Scope: "repo:demo",
			Key: rep2Pub, NotBefore: tRotate.Format(time.RFC3339Nano), NotAfter: tLogExp.Format(time.RFC3339Nano),
		},
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	h2 := trust.Head{Sequence: "2", Hash: mustPacketHash(t, e2)}
	cp2, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema: trust.CheckpointSchema, Domain: domain, Head: h2, Expires: tLogExp.Format(time.RFC3339Nano),
	}, tRotate)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.BuildBundle([]nex.SignedPacket{e1, e2}, cp2)
	if err != nil {
		t.Fatal(err)
	}
	anchor2 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h2, MaxAge: 2 * time.Hour}
	tAudit := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)

	// Live verification against rotated head MUST fail.
	snap2, err := trust.ReplayPinned(b2, anchor2, tAudit)
	if err != nil {
		t.Fatal(err)
	}
	_, err = codec.Verify(rawBracketed, bytes.NewReader(payload), nil, snap2, want, tAudit)
	assertCode(t, err, contract.CodeInactiveKey)

	// Historical verification against rotated head MUST succeed as HistoricalOnly.
	hist, err := attest.VerifyHistorical(
		attest.Archive{Packet: rawBracketed, Payload: payload, Proof: rawProof, Log: b2},
		anchor2,
		attest.TimePins{Policy: policy, RootOperator: "admin", SignerOperator: "builder", AsOf: tAudit.Add(-time.Minute), MaxAge: 2 * time.Minute},
		want,
		tAudit,
	)
	if err != nil {
		t.Fatal(err)
	}
	if hist.Witnesses != 2 || hist.CheckedAt != h2 || hist.SignerID != rep1Pub.ID() {
		t.Fatalf("unexpected historical result: %+v", hist)
	}
}

type phaseAuth struct {
	begin  func(context.Context, string, string) (nex.SignedPacket, error)
	finish func(context.Context, nex.SignedPacket, []byte) (nex.SignedPacket, error)
}

func (p phaseAuth) Begin(ctx context.Context, profile, intent string) (nex.SignedPacket, error) {
	return p.begin(ctx, profile, intent)
}
func (p phaseAuth) Finish(ctx context.Context, challenge nex.SignedPacket, packet []byte) (nex.SignedPacket, error) {
	return p.finish(ctx, challenge, packet)
}

func TestVerifyClaimChange(t *testing.T) {
	state := []byte(`{"claim":"build-reproduced","status":"active"}`)
	sr := jsonRef(state)
	createRaw, _ := json.Marshal(attest.ClaimChange{
		Schema: attest.ClaimSchema, Graph: "g1", Claim: "c1", Revision: "1", Op: "create", State: &sr,
	})
	cc, err := attest.VerifyClaimChange(createRaw, bytes.NewReader(state), "g1", "c1", 1, 1<<20)
	if err != nil || cc.Op != "create" {
		t.Fatalf("valid create failed: %+v err=%v", cc, err)
	}
	// Replace at rev 1 must fail.
	badReplace, _ := json.Marshal(attest.ClaimChange{
		Schema: attest.ClaimSchema, Graph: "g1", Claim: "c1", Revision: "1", Op: "replace", State: &sr,
	})
	_, err = attest.VerifyClaimChange(badReplace, bytes.NewReader(state), "g1", "c1", 1, 1<<20)
	assertCode(t, err, contract.CodeWrongContext)

	// Revoke at rev 2 requires absent state.
	revokeRaw, _ := json.Marshal(attest.ClaimChange{
		Schema: attest.ClaimSchema, Graph: "g1", Claim: "c1", Revision: "2", Op: "revoke",
	})
	cc, err = attest.VerifyClaimChange(revokeRaw, nil, "g1", "c1", 2, 1<<20)
	if err != nil || cc.Op != "revoke" || cc.State != nil {
		t.Fatalf("valid revoke failed: %+v err=%v", cc, err)
	}
	_, err = attest.VerifyClaimChange(revokeRaw, bytes.NewReader(state), "g1", "c1", 2, 1<<20)
	assertCode(t, err, contract.CodeWrongContext)
}

func mustPacketHash(t *testing.T, p nex.SignedPacket) string {
	t.Helper()
	id, err := p.TryPacketHash()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
