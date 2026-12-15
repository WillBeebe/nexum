package lineage

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/packetmux"
)

// PacketBook transports a public origin and one audience's signed disclosures.
// Its directory ID must be authenticated separately by the receiver.
type PacketBook struct {
	Directory packetmux.Directory
	Packets   []nex.SignedPacket
}

// Reading is a verified projection. Sources[i] is the private node ID cited
// by Statements[i]. These IDs are local metadata, omitted from reading JSON.
// Retain the PacketBook for verification when crossing a trust boundary.
type Reading struct {
	Subject, Head, Audience, Root string
	Statements                    []string
	Sources                       []string `json:"-"`
}

// PackShared signs two interleaved audit streams only after checking the
// authority and the complete approved publication chain against its pins.
// No private events or keys are needed by the recipient.
func (o Origin) PackShared(key nex.Identity, pin, head, audience string, approved []Disclosure, now time.Time) (PacketBook, error) {
	author, err := key.Public()
	if err != nil || len(approved) == 0 || o.Authority.Validate() != nil || author.ID() != o.Authority.ID() {
		return PacketBook{}, ErrInvalid
	}
	if _, err = o.VerifyShared(pin, head, audience, approved); err != nil {
		return PacketBook{}, err
	}
	origin, err := json.Marshal(o)
	if err != nil {
		return PacketBook{}, err
	}
	// Bound the output while building the canonical JSON array. A valid
	// ledger can exceed the size of a single transfer.
	var decisions bytes.Buffer
	decisions.WriteByte('[')
	for i, d := range approved {
		b, err := json.Marshal(d)
		if err != nil {
			return PacketBook{}, err
		}
		if i != 0 {
			decisions.WriteByte(',')
		}
		if len(b) > packetmux.MaxBytes-len(origin)-decisions.Len()-1 {
			return PacketBook{}, packetmux.ErrInvalid
		}
		decisions.Write(b)
	}
	decisions.WriteByte(']')
	directory, packets, err := packetmux.Pack(key, map[string]packetmux.Stream{
		"origin":    {Kind: nex.PacketKindAudit, Body: origin},
		"decisions": {Kind: nex.PacketKindAudit, Body: decisions.Bytes()},
	}, nex.DefaultPacketPayloadBytes, now)
	if err != nil {
		return PacketBook{}, err
	}
	return PacketBook{Directory: directory, Packets: packets}, nil
}

// Comparing with the typed encoding rejects duplicate keys, case aliases,
// unknown fields, invalid UTF-8 and alternate representations of signed data.
func canonicalJSON(raw []byte, dst any) bool {
	if json.Unmarshal(raw, dst) != nil {
		return false
	}
	b, err := json.Marshal(dst)
	return err == nil && bytes.Equal(raw, b)
}

// Decode one bounded disclosure at a time. Even a small packet stream could
// otherwise expand into millions of zero-value disclosures via JSON nulls.
func readDisclosures(raw []byte) ([]Disclosure, error) {
	if len(raw) < 3 || raw[0] != '[' || raw[len(raw)-1] != ']' {
		return nil, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, ErrInvalid
	}
	var proofs []Disclosure
	offset := 1
	for dec.More() {
		if len(proofs) >= decision.MaxNodes {
			return nil, ErrInvalid
		}
		var item json.RawMessage
		if dec.Decode(&item) != nil {
			return nil, ErrInvalid
		}
		// Both nodes can have 256 extra parents. Audience and summary each
		// allow 4096 bytes with up to six bytes of JSON escaping per byte.
		if len(item) > 128<<10 || !bytes.HasPrefix(raw[offset:], item) {
			return nil, ErrInvalid
		}
		var d Disclosure
		if !canonicalJSON(item, &d) {
			return nil, ErrInvalid
		}
		proofs = append(proofs, d)
		offset += len(item)
		if offset == len(raw)-1 {
			return proofs, nil
		}
		if offset >= len(raw) || raw[offset] != ',' {
			return nil, ErrInvalid
		}
		offset++
	}
	return nil, ErrInvalid
}

// Read verifies the pinned directory, exact signed streams, author, subject,
// publication tip and audience. It returns no partial result on failure.
func (book PacketBook) Read(author nex.Public, subject, head, audience, manifest string) (Reading, *decision.Graph, error) {
	var empty Reading
	if head == "" || len(book.Directory) != 2 || len(book.Packets) > packetmux.MaxPackets ||
		book.Directory[0].StreamID != "decisions" || book.Directory[1].StreamID != "origin" ||
		book.Directory[0].Kind != nex.PacketKindAudit || book.Directory[1].Kind != nex.PacketKindAudit {
		return empty, nil, ErrInvalid
	}
	receiver, err := packetmux.New(author, manifest, book.Directory)
	if err != nil {
		return empty, nil, err
	}
	for _, p := range book.Packets {
		if err := receiver.Accept(p); err != nil {
			return empty, nil, err
		}
	}
	payloads, err := receiver.ReadAll()
	if err != nil {
		return empty, nil, err
	}
	var o Origin
	if len(payloads["origin"]) > 1024 || !canonicalJSON(payloads["origin"], &o) || o.Authority.ID() != author.ID() {
		return empty, nil, ErrInvalid
	}
	proofs, err := readDisclosures(payloads["decisions"])
	if err != nil {
		return empty, nil, err
	}
	graph, err := o.VerifyShared(subject, head, audience, proofs)
	if err != nil {
		return empty, nil, err
	}
	reading := Reading{Subject: subject, Head: head, Audience: audience, Root: graph.Root()}
	for _, d := range proofs {
		reading.Statements = append(reading.Statements, d.Summary)
		reading.Sources = append(reading.Sources, d.Source.ID())
	}
	return reading, graph, nil
}
