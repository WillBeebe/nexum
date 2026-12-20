package contract_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/WillBeebe/nexum/v3/contract/attest"
	x "github.com/WillBeebe/nexum/v3/contract/execution"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

func file(name string) []byte { return must(os.ReadFile("testdata/" + name + ".json")) }
func parse[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw(v), b) {
		t.Fatal("fixture is not canonical")
	}
	return v
}

// This is a fixture consistency check, NOT a general-purpose verifier.
func TestGoldenBindings(t *testing.T) {
	root := parse[nex.Public](t, file("root"))
	if root.ID() != "3b18148bc250cafc8217b71c66a368dcce18b694e0879b92fb522530e3883767" {
		t.Fatal("unexpected root", root.ID())
	}
	if err := root.Validate(); err != nil {
		t.Fatal(err)
	}
	keys := map[string]trust.Delegation{}
	b := parse[trust.TrustBundle](t, file("bundle"))
	later := parse[trust.TrustBundle](t, file("later"))
	if len(b.Events) != 4 || len(later.Events) != 5 {
		t.Fatal("unexpected log size")
	}
	h := trust.Head{Sequence: "0", Hash: sha(nil)}
	var floor trust.Head
	for i, p := range later.Events {
		if err := nex.VerifyPacket(root, p); err != nil {
			t.Fatal(err)
		}
		e := parse[trust.Event](t, p.PayloadBytes)
		if e.Previous != h.Hash || e.Sequence != strconv.Itoa(i+1) {
			t.Fatal("event linkage")
		}
		if e.Target != "" {
			delete(keys, e.Target)
		}
		if e.Next != nil {
			keys[e.Next.Key.ID()] = *e.Next
		}
		h = trust.Head{Sequence: e.Sequence, Hash: must(p.TryPacketHash())}
		if i < len(b.Events) && !bytes.Equal(raw(b.Events[i]), raw(p)) {
			t.Fatal("not a prefix")
		}
		if i == 3 {
			floor = h
		}
	}
	for _, v := range []struct {
		b    trust.TrustBundle
		head trust.Head
	}{{b, floor}, {later, h}} {
		if err := nex.VerifyPacket(root, v.b.Checkpoint); err != nil {
			t.Fatal(err)
		}
		if parse[trust.Checkpoint](t, v.b.Checkpoint.PayloadBytes).Head != v.head {
			t.Fatal("checkpoint")
		}
	}
	for _, name := range []string{"report", "grant", "denied"} {
		p := parse[nex.SignedPacket](t, file(name+"-packet"))
		d := keys[p.AuthorID]
		if err := nex.VerifyPacket(d.Key, p); err != nil {
			t.Fatal(err)
		}
		a := parse[attest.Attestation](t, p.PayloadBytes)
		if a.Head != floor || a.Payload != ref(file(name)) || a.Role != d.Role || a.Principal != d.Principal || a.Scope != d.Scope {
			t.Fatal(name, "binding")
		}
		r := nex.ArtifactRef{Digest: a.Payload.SHA256, MediaType: a.Payload.MediaType, Size: must(strconv.ParseUint(a.Payload.Size, 10, 64))}
		if err := r.Verify(bytes.NewReader(file(name))); err != nil {
			t.Fatal(err)
		}
		if r.Verify(bytes.NewReader(append(file(name), '\n'))) == nil {
			t.Fatal("accepted extra byte")
		}
	}
	g := parse[x.ExecutionGrant](t, file("grant"))
	r := parse[x.SandboxAttestation](t, file("denied"))
	p := parse[nex.SignedPacket](t, file("grant-packet"))
	a := parse[attest.Attestation](t, file("denied-body"))
	m := parse[nex.EvidenceManifest](t, file("manifest"))
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if *a.Manifest != ref(file("manifest")) || m.Inputs[0].Ref.Digest != r.GrantSHA256 || r.GrantID != must(p.TryPacketHash()) || r.GrantSHA256 != sha(file("grant")) || r.Attempt != g.Attempt || r.Reservation != g.Reservation || r.Session != g.Session || r.Host != g.Host || r.Outcome != "denied" || r.Started != "" || r.Result != nil {
		t.Fatal("denied receipt binding")
	}
	if len(g.Required) != len(r.Controls) {
		t.Fatal("missing control")
	}
	for i, c := range r.Controls {
		if c.Name != g.Required[i] || c.State == "applied" || c.Proof != nil {
			t.Fatal("unexpected control")
		}
	}
}

func TestRFC(t *testing.T) {
	doc := must(os.ReadFile("../docs/PHASE2_CONTRACTS.md"))
	_, rest, ok := bytes.Cut(doc, []byte("```json\n"))
	if !ok {
		t.Fatal("missing example")
	}
	example, _, ok := bytes.Cut(rest, []byte("```"))
	if !ok {
		t.Fatal("unclosed example")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, example); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(compact.Bytes(), file("report-body")) {
		t.Fatal("wire example differs from vector")
	}
	root := parse[nex.Public](t, file("root"))
	if !bytes.Contains(doc, []byte(root.ID())) || bytes.Contains(doc, []byte(sha(file("root")))) {
		t.Fatal("pin the native ID, not file hash")
	}
	for _, name := range []string{"event-1", "event-4", "report"} {
		p := parse[nex.SignedPacket](t, file(name+"-packet"))
		if !bytes.Contains(doc, []byte(must(p.TryPacketHash()))) {
			t.Fatal(name, "wrong packet ID in RFC")
		}
	}
	if bytes.Contains(doc, []byte("file:///")) {
		t.Fatal("local path in portable draft")
	}
}
