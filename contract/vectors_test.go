package contract_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	x "github.com/WillBeebe/nexum/v3/contract/execution"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

// All fixture identities are publicly reproducible. Never trust these keys.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func identity(label string) nex.Identity {
	sig := sha256.Sum256([]byte("EXAMPLE ONLY: sign " + label))
	enc := sha256.Sum256([]byte("EXAMPLE ONLY: encrypt " + label))
	enc[0] &= 248
	enc[31] &= 127
	enc[31] |= 64
	return nex.Identity{Signing: ed25519.NewKeyFromSeed(sig[:]), Encryption: must(ecdh.X25519().NewPrivateKey(enc[:])).Bytes()}
}
func sha(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func ref(b []byte) contract.Ref {
	return contract.Ref{SHA256: sha(b), Size: strconv.Itoa(len(b)), MediaType: "application/json"}
}
func raw(v any) []byte     { return must(json.Marshal(v)) }
func stamp(min int) string { return fmt.Sprintf("2026-12-20T12:%02d:00Z", min) }
func TestVectors(t *testing.T) {
	save := func(name string, b []byte) {
		t.Helper()
		path := "testdata/" + name + ".json"
		if os.Getenv("UPDATE_VECTORS") == "1" {
			if err := os.WriteFile(path, b, 0644); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(must(os.ReadFile(path)), b) {
			t.Fatal("wire mismatch:", name)
		}
	}
	packet := func(name string, id nex.Identity, kind nex.PacketKind, prefix string, minute int, body any) nex.SignedPacket {
		t.Helper()
		pub := must(id.Public())
		b := raw(body)
		stream := prefix + sha(b)
		p := must(nex.SignPacket(id, nex.SignedPacket{Version: 1, StreamID: stream, Kind: kind, TotalPackets: 1, PrevPacketHash: must(nex.PacketGenesisHash(stream, kind, pub.ID())), CreatedAtUTC: stamp(minute), PayloadBytes: b}))
		save(name+"-body", b)
		save(name+"-packet", raw(p))
		var got nex.SignedPacket
		if err := json.Unmarshal(raw(p), &got); err != nil {
			t.Fatal(err)
		}
		if err := nex.VerifyPacket(pub, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.PayloadBytes, b) || got.PayloadSHA256 != sha(b) || must(got.TryPacketHash()) != must(p.TryPacketHash()) {
			t.Fatal("roundtrip", name)
		}
		got.PayloadBytes[0] ^= 1
		if nex.VerifyPacket(pub, got) == nil {
			t.Fatal("accepted changed body", name)
		}
		t.Log(name, must(p.TryPacketHash()))
		return p
	}
	root := identity("root")
	save("root", raw(must(root.Public())))
	const domain = "lab.example"
	const scope = "repo:demo"
	const aud = "review.example"
	var events []nex.SignedPacket
	head := trust.Head{Sequence: "0", Hash: sha(nil)}
	event := func(op, target, who, role, key string) {
		n := len(events) + 1
		e := trust.Event{Schema: trust.EventSchema, Domain: domain, Sequence: strconv.Itoa(n), Previous: head.Hash, Op: op, Target: target}
		if op != "revoke" {
			e.Next = &trust.Delegation{Principal: who, Role: role, Scope: scope, Key: must(identity(key).Public()), NotBefore: stamp(n), NotAfter: stamp(59)}
		} else {
			e.Reason = "compromise"
		}
		p := packet("event-"+e.Sequence, root, nex.PacketKindAudit, "key-event/v1/", n, e)
		events = append(events, p)
		head = trust.Head{Sequence: e.Sequence, Hash: must(p.TryPacketHash())}
	}
	bundle := func(name string, min int) {
		cp := packet(name+"-checkpoint", root, nex.PacketKindAudit, "key-checkpoint/v1/", min, trust.Checkpoint{Schema: trust.CheckpointSchema, Domain: domain, Head: head, Expires: stamp(50)})
		save(name, raw(trust.TrustBundle{Schema: trust.BundleSchema, Events: events, Checkpoint: cp}))
	}
	event("delegate", "", "issuer", "grant_issuer", "issuer")
	event("delegate", "", "host-a", "host_attester", "host")
	event("delegate", "", "speculum", "reporter", "old")
	old := must(identity("old").Public()).ID()
	event("rotate", old, "speculum", "reporter", "new")
	bundle("bundle", 4)
	sign := func(name, key, who, role, kind, subject string, min int, body []byte, attempt *contract.Attempt, manifest *contract.Ref, expiry int) nex.SignedPacket {
		save(name, body)
		a := attest.Attestation{Schema: attest.Schema, Domain: domain, Head: head, Principal: who, Role: role, Scope: scope, Audience: aud, Kind: kind, Subject: subject, Attempt: attempt, Payload: ref(body), Manifest: manifest, Expires: stamp(expiry)}
		return packet(name, identity(key), nex.PacketKindArtifact, "attestation/v1/", min, a)
	}
	report := []byte(`{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"Fixture only.","result":{"verdict":"reproduced"}}`)
	sign("report", "new", "speculum", "reporter", "agent-report/v1", "speculum", 5, report, nil, nil, 35)
	attempt := contract.Attempt{Goal: "demo", Protocol: "p1", Task: "build", Worker: "worker-a", Request: "req-1", Generation: "7", LeaseUntilHeight: "42"}
	// Opaque external pins are synthetic. The vectors test wire compatibility, not launch readiness.
	session := "1234567890abcdef1234567890abcdef"
	observer := fmt.Sprintf("%x", must(identity("observer").Public()).Signing)
	res := x.Reservation{ID: "r1", Fence: "9", Machine: "m1", GrantsSHA256: sha([]byte("synthetic grants"))}
	limits := x.Limits{CPUMilli: "1000", MemoryBytes: "2147483648", TimeoutSeconds: "600", MaxOpenFiles: "256", ComputeCredits: "20", SpendUSDMicros: "0", Models: []x.Model{}, Mounts: []x.Mount{{Kind: "directory", Path: "results", Access: "read_write"}, {Kind: "file", Path: "src/input.json", Access: "read"}}, Tools: []string{"parser"}, Regions: []string{"us"}, EnvAllowlist: []string{}, Egress: "deny"}
	required := []string{"budget", "cpu", "egress", "environment", "files", "memory", "models", "mounts", "observer", "region", "timeout", "tools"}
	g := x.ExecutionGrant{Schema: x.GrantSchema, Attempt: attempt, AgreementDigest: sha([]byte("synthetic agreement")), Revision: "2", Reservation: res, ProfileDigest: sha([]byte("synthetic profile")), Host: "host-a", Session: session, Observer: observer, NotBefore: stamp(6), Expires: stamp(25), Limits: limits, Required: required}
	gp := sign("grant", "issuer", "issuer", "grant_issuer", x.GrantSchema, session, 6, raw(g), &attempt, nil, 25)
	gr := ref(raw(g))
	manifest := nex.EvidenceManifest{Inputs: []nex.NamedArtifact{{Name: "execution_grant", Ref: nex.ArtifactRef{Digest: gr.SHA256, Size: uint64(len(raw(g))), MediaType: gr.MediaType}}}, Outputs: []nex.NamedArtifact{}, MethodHash: sha([]byte("synthetic method")), Claims: []string{}}
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	save("manifest", raw(manifest))
	mr := ref(raw(manifest))
	// A valid host signature with no enforcement evidence MUST NOT be accepted as success.
	r := x.SandboxAttestation{Schema: x.ReceiptSchema, GrantID: must(gp.TryPacketHash()), GrantSHA256: gr.SHA256, Attempt: attempt, Reservation: res, Host: g.Host, Session: session, Ended: stamp(7), Outcome: "denied"}
	for _, name := range required {
		state := "untested"
		if name == "mounts" {
			state = "unsupported"
		}
		r.Controls = append(r.Controls, x.Control{Name: name, State: state})
	}
	sign("denied", "host", "host-a", "host_attester", x.ReceiptSchema, session, 7, raw(r), &attempt, &mr, 35)
	event("revoke", old, "", "", "")
	bundle("later", 8)
}
