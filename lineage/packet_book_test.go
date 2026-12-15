package lineage

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/packetmux"
)

func TestPacketBook(t *testing.T) {
	key, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	other, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	stranger, _ := other.Public()
	o, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	const audience = "review"
	pin := o.ID()
	at := time.Now().UTC()
	summaries := []string{strings.Repeat("&", 1000), "I changed my mind <again> 🎶"}
	var events []Event
	var approved []Disclosure
	var sources []string
	var previous, head string
	for _, summary := range summaries {
		e, err := o.Record(key, previous, nex.Hash("choice"), nil, []byte("private thoughts"), summary)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
		previous = e.Node.ID()
		sources = append(sources, previous)
		g, err := o.Restore(pin, previous, events)
		if err != nil {
			t.Fatal(err)
		}
		d, err := o.Publish(key, g, e, audience, head, nil)
		if err != nil {
			t.Fatal(err)
		}
		approved = append(approved, d)
		head = d.Publication.ID()
	}
	book, err := o.PackShared(key, pin, head, audience, approved, at)
	if err != nil {
		t.Fatal(err)
	}
	manifest := book.Directory.ID()
	origin, _ := json.Marshal(o)
	decisions, _ := json.Marshal(approved)
	// An independently packed book exercises the original two-stream format.
	pack := func(signer nex.Identity, registration, chain []byte, kind nex.PacketKind) PacketBook {
		t.Helper()
		dir, packets, err := packetmux.Pack(signer, map[string]packetmux.Stream{
			"origin":    {Kind: nex.PacketKindAudit, Body: registration},
			"decisions": {Kind: kind, Body: chain},
		}, nex.DefaultPacketPayloadBytes, at)
		if err != nil {
			t.Fatal(err)
		}
		return PacketBook{Directory: dir, Packets: packets}
	}
	t.Run("wire compatibility", func(t *testing.T) {
		legacy := pack(key, origin, decisions, nex.PacketKindAudit)
		wire, err := json.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(book)
		if err != nil || !bytes.Equal(got, wire) || len(book.Packets) < 3 {
			t.Fatal("wire format changed", err)
		}
		var decoded PacketBook
		if err := json.Unmarshal(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		r, g, err := decoded.Read(o.Authority, pin, head, audience, manifest)
		if err != nil {
			t.Fatal(err)
		}
		expected, err := o.VerifyShared(pin, head, audience, approved)
		if err != nil || g.Root() != expected.Root() {
			t.Fatal("unexpected publication graph", err)
		}
		want := Reading{Subject: pin, Head: head, Audience: audience, Root: expected.Root(), Statements: summaries, Sources: sources}
		if !reflect.DeepEqual(r, want) {
			t.Fatal("projection lost statement or source order")
		}
		projection, err := json.Marshal(r)
		if err != nil || bytes.Contains(projection, []byte("Sources")) || bytes.Contains(projection, []byte(previous)) {
			t.Fatal("source IDs in reading JSON", err)
		}
	})

	t.Run("issuer checks approvals", func(t *testing.T) {
		reject := func(signer nex.Identity, subject, tip, target string, chain []Disclosure) {
			t.Helper()
			b, err := o.PackShared(signer, subject, tip, target, chain, at)
			if err == nil || len(b.Directory) != 0 || len(b.Packets) != 0 {
				t.Fatal("issued an invalid history")
			}
		}
		reject(other, pin, head, audience, approved)
		reject(key, head, head, audience, approved)
		reject(key, pin, head, "other", approved)
		reject(key, pin, head, audience, approved[:1])
		reject(key, pin, "", audience, nil)
		bad := slices.Clone(approved)
		bad[0].Summary = "invented"
		reject(key, pin, head, audience, bad)
	})

	reject := func(t *testing.T, b PacketBook, author nex.Public, subject, tip, target, directory string) {
		t.Helper()
		r, g, err := b.Read(author, subject, tip, target, directory)
		if err == nil || g != nil || !reflect.DeepEqual(r, Reading{}) {
			t.Fatal("released an invalid reading")
		}
	}
	t.Run("receiver pins and completeness", func(t *testing.T) {
		reject(t, book, stranger, pin, head, audience, manifest)
		reject(t, book, o.Authority, head, head, audience, manifest)
		reject(t, book, o.Authority, pin, approved[0].Publication.ID(), audience, manifest)
		reject(t, book, o.Authority, pin, head, "other", manifest)
		reject(t, book, o.Authority, pin, head, audience, "")
		b := pack(other, origin, decisions, nex.PacketKindAudit)
		reject(t, b, stranger, pin, head, audience, b.Directory.ID())
		b = book
		b.Packets = b.Packets[:len(b.Packets)-1]
		reject(t, b, o.Authority, pin, head, audience, manifest)
		b.Packets = append(slices.Clone(book.Packets), book.Packets[0])
		reject(t, b, o.Authority, pin, head, audience, manifest)
	})

	// Author signatures and directory pins are valid in every case.
	for _, tc := range []struct {
		name                string
		registration, chain []byte
		kind                nex.PacketKind
	}{
		{"duplicate origin field", bytes.Replace(origin, []byte("{"), []byte(`{"Nonce":"bogus",`), 1), decisions, nex.PacketKindAudit},
		{"case alias", origin, bytes.Replace(decisions, []byte(`"Summary":`), []byte(`"summary":"other","Summary":`), 1), nex.PacketKindAudit},
		{"nested unknown field", origin, bytes.Replace(decisions, []byte(`"record":{`), []byte(`"record":{"other":1,`), 1), nex.PacketKindAudit},
		{"extra array", origin, append(slices.Clone(decisions), '[', ']'), nex.PacketKindAudit},
		{"space after comma", origin, bytes.Replace(decisions, []byte("},{"), []byte("}, {"), 1), nex.PacketKindAudit},
		{"nulls", origin, []byte("[null,null]"), nex.PacketKindAudit},
		{"unsigned edit", origin, bytes.Replace(decisions, []byte("mind"), []byte("answer"), 1), nex.PacketKindAudit},
		{"other kind", origin, decisions, nex.PacketKindReview},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := pack(key, tc.registration, tc.chain, tc.kind)
			reject(t, b, o.Authority, pin, head, audience, b.Directory.ID())
		})
	}
}
