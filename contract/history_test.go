package contract_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/execution"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

// These fixtures simulate independent administrators; all test identities are public.
type testSigner struct{ nex.Identity }

func (s testSigner) SignPacket(_ context.Context, p nex.SignedPacket) (nex.SignedPacket, error) {
	return nex.SignPacket(s.Identity, p)
}
func utc(min, sec int) time.Time { return time.Date(2026, 12, 20, 12, min, sec, 0, time.UTC) }
func envelope(signer string, at time.Time, kind nex.PacketKind, prefix string, body any) nex.SignedPacket {
	id := identity(signer)
	pub := must(id.Public())
	b := raw(body)
	sid := prefix + sha(b)
	return must(nex.SignPacket(id, nex.SignedPacket{Version: 1, StreamID: sid, Kind: kind, TotalPackets: 1, PrevPacketHash: must(nex.PacketGenesisHash(sid, kind, pub.ID())), CreatedAtUTC: at.Format(time.RFC3339Nano), PayloadBytes: b}))
}

type fixture struct {
	in                attest.Archive
	anchor            trust.Anchor
	pins              attest.TimePins
	want              attest.Expect
	now               time.Time
	a                 attest.Attestation
	begin, issue, end time.Time
	signer            string
	names             map[string]string
}

func (f *fixture) check() (attest.Historical, error) {
	return attest.VerifyHistorical(f.in, f.anchor, f.pins, f.want, f.now)
}
func fresh(t *testing.T) *fixture {
	t.Helper()
	log := parse[trust.TrustBundle](t, file("bundle"))
	root := must(identity("root").Public())
	head := trust.Head{Sequence: "4", Hash: must(log.Events[3].TryPacketHash())}
	// Reporter retired at 12:04. Its signed evidence expired at 12:06. Audit at 12:40.
	a := parse[attest.Attestation](t, file("report-body"))
	a.Head = trust.Head{Sequence: "3", Hash: must(log.Events[2].TryPacketHash())}
	a.Expires = stamp(6)
	names := map[string]string{}
	p := attest.TimePolicy{Schema: attest.TimePolicySchema, FariSHA256: attest.PolicySHA256, Quorum: "2", MaxSpanMS: "30000"}
	for i := 1; i <= 3; i++ {
		name := "clock-" + strconv.Itoa(i)
		k := must(identity(name).Public())
		names[k.ID()] = name
		p.Authorities = append(p.Authorities, attest.Authority{Operator: name, Key: k, From: stamp(0), Until: stamp(10), ErrorMS: "250"})
	}
	slices.SortFunc(p.Authorities, func(a, b attest.Authority) int { return strings.Compare(a.Key.ID(), b.Key.ID()) })
	f := &fixture{in: attest.Archive{Payload: file("report"), Log: file("bundle")}, anchor: trust.Anchor{Root: root, Domain: a.Domain, Floor: head, MaxAge: time.Hour}, pins: attest.TimePins{Policy: p, SignerOperator: "builder", RootOperator: "admin", AsOf: utc(39, 0), MaxAge: 2 * time.Minute}, want: attest.Expect{Domain: a.Domain, Principal: a.Principal, Role: a.Role, Scope: a.Scope, Audience: a.Audience, Kind: a.Kind, Subject: a.Subject, MaxBytes: 1 << 20, MaxAge: time.Minute}, now: utc(40, 0), a: a, signer: "old", begin: utc(3, 10), issue: utc(3, 15), end: utc(3, 20), names: names}
	f.makeProof(2)
	return f
}
func (f *fixture) makeProof(n int) {
	profile := must(attest.ProfileID(f.pins.Policy))
	intent := must(attest.Intent(f.a))
	var challenges []nex.SignedPacket
	for i := 0; i < n; i++ {
		name := f.names[f.pins.Policy.Authorities[i].Key.ID()]
		start := attest.TimeChallenge{Schema: attest.ChallengeSchema, ProfileSHA256: profile, IntentSHA256: intent, Nonce: sha([]byte("TEST ONLY: nonce " + name))}
		challenges = append(challenges, envelope(name, f.begin, nex.PacketKindAudit, "time-challenge/v1/", start))
	}
	f.a.TimeChallengesSHA256 = must(attest.ChallengeSet(challenges))
	p := envelope(f.signer, f.issue, nex.PacketKindArtifact, "attestation/v1/", f.a)
	f.in.Packet = raw(p)
	v := attest.TimeProof{Schema: attest.ProofSchema}
	for _, c := range challenges {
		r := attest.TimeReceipt{Schema: attest.StampSchema, ChallengeID: must(c.TryPacketHash()), PacketID: must(p.TryPacketHash()), PacketSHA256: sha(f.in.Packet)}
		v.Pairs = append(v.Pairs, attest.TimePair{Challenge: c, Receipt: envelope(f.names[c.AuthorID], f.end, nex.PacketKindAudit, "time-receipt/v1/", r)})
	}
	f.in.Proof = raw(v)
}
func TestHistoricalVectors(t *testing.T) {
	f := fresh(t)
	v, err := f.check()
	if err != nil {
		t.Fatal(err)
	}
	if !v.Earliest.Equal(f.begin.Add(-250*time.Millisecond)) || !v.Latest.Equal(f.end.Add(250*time.Millisecond)) || v.Witnesses != 2 || v.CheckedAt != f.anchor.Floor {
		t.Fatal(v)
	}
	t.Logf("archive: %s, profile: %s; [%s, %s]", v.PacketID, v.ProfileSHA256, v.Earliest, v.Latest)
	l := must(trust.ReplayPinned(f.in.Log, f.anchor, f.now))
	if _, err := l.Resolve(trust.Query{KeyID: v.SignerID, Principal: f.a.Principal, Role: f.a.Role, Scope: f.a.Scope, SignedAt: f.issue, Now: f.now, At: f.a.Head}); err == nil {
		t.Fatal("retired key passed current gate")
	}
	pairs := parse[attest.TimeProof](t, f.in.Proof).Pairs
	fixtures := map[string][]byte{"archive-body": raw(f.a), "archive-packet": f.in.Packet, "archive-proof": f.in.Proof, "time-policy": raw(f.pins.Policy), "time-challenge-body": pairs[0].Challenge.PayloadBytes, "time-receipt-body": pairs[0].Receipt.PayloadBytes}
	for name, b := range fixtures {
		if os.Getenv("UPDATE_VECTORS") == "1" {
			if err := os.WriteFile("testdata/"+name+".json", b, 0644); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(b, file(name)) {
			t.Fatal(name)
		}
	}
}
func (f *fixture) useLater(t *testing.T, reason string) {
	log := parse[trust.TrustBundle](t, file("later"))
	e := parse[trust.Event](t, log.Events[4].PayloadBytes)
	e.Reason = reason
	log.Events[4] = envelope("root", utc(5, 0), nex.PacketKindAudit, "key-event/v1/", e)
	f.anchor.Floor = trust.Head{Sequence: "5", Hash: must(log.Events[4].TryPacketHash())}
	log.Checkpoint = envelope("root", utc(8, 0), nex.PacketKindAudit, "key-checkpoint/v1/", trust.Checkpoint{Schema: trust.CheckpointSchema, Domain: f.a.Domain, Head: f.anchor.Floor, Expires: stamp(50)})
	f.in.Log = raw(log)
}
func TestRoutineRetirementAndExpiry(t *testing.T) {
	for _, reason := range []string{"withdrawn", "superseded"} {
		f := fresh(t)
		f.useLater(t, reason)
		if _, err := f.check(); err != nil {
			t.Fatal(err)
		}
	}
	f := fresh(t)
	f.begin = utc(3, 40)
	f.issue = utc(3, 50)
	f.end = utc(3, 59).Add(749999999 * time.Nanosecond)
	f.makeProof(3)
	if _, err := f.check(); err != nil {
		t.Fatal("last nanosecond", err)
	}
	// Refresh the checkpoint after a separate reporter has aged out naturally.
	f = fresh(t)
	f.a = parse[attest.Attestation](t, file("report-body"))
	f.signer = "new"
	f.begin = utc(5, 0)
	f.issue = utc(5, 5)
	f.end = utc(5, 10)
	f.makeProof(2)
	log := parse[trust.TrustBundle](t, f.in.Log)
	log.Checkpoint = envelope("root", utc(60, 0), nex.PacketKindAudit, "key-checkpoint/v1/", trust.Checkpoint{Schema: trust.CheckpointSchema, Domain: f.a.Domain, Head: f.anchor.Floor, Expires: utc(80, 0).Format(time.RFC3339Nano)})
	f.in.Log = raw(log)
	f.now = utc(61, 0)
	f.pins.AsOf = utc(60, 0)
	if _, err := f.check(); err != nil {
		t.Fatal("ordinary expiry", err)
	}
}
func TestHistoryRefusals(t *testing.T) {
	cases := []struct {
		name, code string
		change     func(*fixture)
	}{
		{"unwitnessed", "missing_time", func(f *fixture) { f.in.Proof = nil }},
		{"signer_only_time", "missing_time", func(f *fixture) { f.in.Packet = file("report-packet") }},
		{"payload_swap", "digest_mismatch", func(f *fixture) { f.in.Payload = append(f.in.Payload, '\n') }},
		{"wrong_audience", "wrong_context", func(f *fixture) { f.want.Audience = "other" }},
		{"other_role", "untrusted", func(f *fixture) { f.want.Role = "host_attester" }},
		{"other_domain", "untrusted", func(f *fixture) { f.anchor.Domain = "other" }},
		{"policy_swap", "untrusted", func(f *fixture) { f.pins.Policy.FariSHA256 = sha(nil) }},
		{"profile_substitution", "bad_time", func(f *fixture) { f.pins.Policy.Quorum = "1" }},
		{"short_quorum", "bad_time", func(f *fixture) { f.makeProof(1) }},
		{"same_operator", "untrusted", func(f *fixture) { p := f.pins.Policy.Authorities; p[1].Operator = p[0].Operator; f.makeProof(2) }},
		{"self_timestamp", "untrusted", func(f *fixture) { f.pins.SignerOperator = f.pins.Policy.Authorities[0].Operator }},
		{"root_clock", "untrusted", func(f *fixture) { f.pins.RootOperator = f.pins.Policy.Authorities[0].Operator }},
		{"blocked_clock", "revoked", func(f *fixture) { f.pins.BlockedKeys = []string{f.pins.Policy.Authorities[1].Key.ID()} }},
		{"stale_clock_status", "stale_head", func(f *fixture) { f.pins.AsOf = utc(38, 0) }},
		{"stale_log", "stale_head", func(f *fixture) { f.now = utc(50, 0) }},
		{"rollback", "rollback", func(f *fixture) { f.anchor.Floor.Sequence = "5" }},
		{"split_view", "fork", func(f *fixture) { f.anchor.Floor.Hash = sha(nil) }},
		{"bad_prefix", "untrusted", func(f *fixture) { f.a.Head.Hash = sha(nil); f.makeProof(2) }},
		{"compromise_after_rotation", "revoked", func(f *fixture) { f.useLater(t, "compromise") }},
		{"cutoff_inclusive", "outside_window", func(f *fixture) {
			f.begin = utc(3, 40)
			f.issue = utc(3, 50)
			f.end = utc(3, 59).Add(750 * time.Millisecond)
			f.makeProof(2)
		}},
		{"before_delegation", "outside_window", func(f *fixture) { f.begin = utc(3, 0); f.makeProof(2) }},
		{"expired_at_stamp", "outside_window", func(f *fixture) { f.a.Expires = utc(3, 20).Format(time.RFC3339); f.makeProof(2) }},
		{"backdated_signature", "bad_time", func(f *fixture) { f.issue = utc(3, 1); f.makeProof(2) }},
		{"too_wide", "bad_time", func(f *fixture) { f.end = utc(3, 45); f.makeProof(2) }},
		{"clock_key_expired", "bad_time", func(f *fixture) { f.pins.Policy.Authorities[0].Until = utc(3, 20).Format(time.RFC3339); f.makeProof(2) }},
		{"changed_signature", "bad_packet", func(f *fixture) {
			p := parse[nex.SignedPacket](t, f.in.Packet)
			p.Signature[0] ^= 1
			f.in.Packet = raw(p)
		}},
		{"noncanonical", "malformed", func(f *fixture) { f.in.Packet = append(f.in.Packet, '\n') }},
		{"different_packet_same_intent", "bad_time", func(f *fixture) {
			f.in.Packet = raw(envelope(f.signer, f.issue.Add(time.Second), nex.PacketKindArtifact, "attestation/v1/", f.a))
		}},
		{"swapped_receipts", "untrusted", func(f *fixture) {
			v := parse[attest.TimeProof](t, f.in.Proof)
			v.Pairs[0].Receipt = v.Pairs[1].Receipt
			f.in.Proof = raw(v)
		}},
		{"drop_witness", "bad_time", func(f *fixture) {
			f.makeProof(3)
			v := parse[attest.TimeProof](t, f.in.Proof)
			v.Pairs = v.Pairs[:2]
			f.in.Proof = raw(v)
		}},
		{"repeat_witness", "bad_time", func(f *fixture) {
			v := parse[attest.TimeProof](t, f.in.Proof)
			v.Pairs[1] = v.Pairs[0]
			f.in.Proof = raw(v)
		}},
		{"extra_manifest", "wrong_context", func(f *fixture) { f.in.Manifest = file("manifest") }},
		{"tampered_log", "bad_packet", func(f *fixture) {
			b := parse[trust.TrustBundle](t, f.in.Log)
			b.Events[1].Signature[0] ^= 1
			f.in.Log = raw(b)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fresh(t)
			tc.change(f)
			got, err := f.check()
			var fail *contract.Failure
			if !errors.As(err, &fail) || fail.Code != tc.code || got != (attest.Historical{}) {
				t.Fatalf("got %+v %v want %s", got, err, tc.code)
			}
		})
	}
}
func TestTimeService(t *testing.T) {
	f := fresh(t)
	ctx := context.Background()
	var services []attest.TimeService
	var cs []nex.SignedPacket
	at := f.begin
	for _, key := range f.pins.Policy.Authorities[:2] {
		s := attest.TimeService{Signer: testSigner{identity(f.names[key.Key.ID()])}, Clock: func() (time.Time, error) { return at, nil }}
		services = append(services, s)
		cs = append(cs, must(s.Begin(ctx, must(attest.ProfileID(f.pins.Policy)), must(attest.Intent(f.a)))))
	}
	f.a.TimeChallengesSHA256 = must(attest.ChallengeSet(cs))
	f.in.Packet = raw(envelope(f.signer, f.issue, nex.PacketKindArtifact, "attestation/v1/", f.a))
	at = f.end
	proof := attest.TimeProof{Schema: attest.ProofSchema}
	for i, c := range cs {
		proof.Pairs = append(proof.Pairs, attest.TimePair{Challenge: c, Receipt: must(services[i].Finish(ctx, c, f.in.Packet))})
	}
	f.in.Proof = raw(proof)
	if _, err := f.check(); err != nil {
		t.Fatal(err)
	}
	if _, err := services[0].Finish(ctx, cs[1], f.in.Packet); err == nil {
		t.Fatal("foreign challenge")
	}
	at = f.begin.Add(-time.Second)
	if _, err := services[0].Finish(ctx, cs[0], f.in.Packet); err == nil {
		t.Fatal("clock reversal")
	}
}

func TestHistoricalRunIsOnlyATrace(t *testing.T) {
	g, r := fresh(t), fresh(t)
	load := func(f *fixture, base, signer string, min int) {
		f.useLater(t, "compromise") // The reporter is revoked, not the host or issuer.
		f.a = parse[attest.Attestation](t, file(base+"-body"))
		f.signer = signer
		f.in.Payload = file(base)
		f.begin = utc(min, 1)
		f.issue = utc(min, 5)
		f.end = utc(min, 9)
	}
	load(g, "grant", "issuer", 6)
	g.makeProof(2)
	load(r, "denied", "host", 7)
	r.in.Manifest = file("manifest")
	denied := parse[execution.SandboxAttestation](t, r.in.Payload)
	denied.GrantID = must(parse[nex.SignedPacket](t, g.in.Packet).TryPacketHash())
	r.in.Payload = raw(denied)
	r.a.Payload = ref(r.in.Payload)
	r.makeProof(2)
	want := execution.Expected{Domain: g.a.Domain, Scope: g.a.Scope, Audience: g.a.Audience, Issuer: "issuer", Grant: parse[execution.ExecutionGrant](t, g.in.Payload), MaxAge: time.Minute}
	operators := execution.RunOperators{Host: "host-admin", Worker: "worker-admin"}
	check := func() (execution.Trace, error) {
		return execution.TraceArchive(g.in, r.in, g.anchor, g.pins, operators, want, ref(file("manifest")), g.now)
	}
	trace, err := check()
	if err != nil || trace.ReportedOutcome != "denied" {
		t.Fatal(trace, err)
	}
	operators.Host = g.pins.Policy.Authorities[1].Operator
	if _, err := check(); err == nil {
		t.Fatal("host acted as timestamp authority")
	}
	operators.Host = "host-admin"
	original := r.in.Manifest
	r.in.Manifest = append(bytes.Clone(original), ' ')
	if _, err := check(); err == nil {
		t.Fatal("changed manifest")
	}
	r.in.Manifest = original
	denied.Reservation.Fence = "10"
	r.in.Payload = raw(denied)
	r.a.Payload = ref(r.in.Payload)
	r.makeProof(2)
	if _, err := check(); err == nil {
		t.Fatal("cross-fence receipt")
	}
}

func TestArchiveDocumentation(t *testing.T) {
	doc := must(os.ReadFile("../docs/PHASE2_CONTRACTS.md"))
	blocks := bytes.Split(doc, []byte("```json\n"))
	if len(blocks) < 4 {
		t.Fatal("missing timestamp wire examples")
	}
	for i, name := range []string{"time-challenge-body", "time-receipt-body"} {
		example, _, ok := bytes.Cut(blocks[i+2], []byte("```"))
		if !ok || !bytes.Equal(bytes.TrimSpace(example), file(name)) {
			t.Fatal("stale RFC example", name)
		}
	}
	if !bytes.Contains(doc, []byte(attest.PolicySHA256)) {
		t.Fatal("wrong Fari pin")
	}
}
func TestHistoricalEmergencyBlock(t *testing.T) {
	for _, id := range []string{"old", "root"} {
		f := fresh(t)
		f.pins.BlockedKeys = []string{must(identity(id).Public()).ID()}
		if _, err := f.check(); err == nil {
			t.Fatal("blocked", id)
		}
	}
}
