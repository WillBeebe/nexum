package lineage

import (
	"bytes"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/lineage/internal/lineagecore"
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
	preRes, ferr := lineagecore.TryCheckPackSharedPre(
		err == nil, int64(len(approved)), o.Authority.Validate() == nil, author.ID() == o.Authority.ID(),
	)
	if ferr != nil || !preRes.Ok {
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
		aRes, ferr := lineagecore.TryCheckPackDecisionsAppend(
			int64(len(b)), packetmux.MaxBytes, int64(len(origin)), int64(decisions.Len()),
		)
		if ferr != nil || !aRes.Ok {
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
	var first, last byte
	if len(raw) > 0 {
		first, last = raw[0], raw[len(raw)-1]
	}
	preRes, err := lineagecore.TryCheckDisclosureArrayPre(int64(len(raw)), first, last)
	if err != nil || !preRes.Ok {
		return nil, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, ErrInvalid
	}
	var proofs []Disclosure
	offset := 1
	for dec.More() {
		var item json.RawMessage
		if dec.Decode(&item) != nil {
			return nil, ErrInvalid
		}
		var d Disclosure
		// Both nodes can have 256 extra parents. Audience and summary each
		// allow 4096 bytes with up to six bytes of JSON escaping per byte.
		canonOK := len(item) <= 128<<10 && bytes.HasPrefix(raw[offset:], item) && canonicalJSON(item, &d)
		iRes, err := lineagecore.TryCheckDisclosureItem(
			int64(len(proofs)), decision.MaxNodes, int64(len(item)), bytes.HasPrefix(raw[offset:], item), canonOK,
		)
		if err != nil || !iRes.Ok {
			return nil, ErrInvalid
		}
		proofs = append(proofs, d)
		offset += len(item)
		var sep byte
		if offset < len(raw) {
			sep = raw[offset]
		}
		sRes, err := lineagecore.TryCheckDisclosureSep(int64(offset), int64(len(raw)), sep)
		if err != nil || !sRes.Ok {
			return nil, ErrInvalid
		}
		if sRes.Val == 1 {
			return proofs, nil
		}
		offset++
	}
	return nil, ErrInvalid
}

// Read verifies the pinned directory, exact signed streams, author, subject,
// publication tip and audience. It returns no partial result on failure.
func (book PacketBook) Read(author nex.Public, subject, head, audience, manifest string) (Reading, *decision.Graph, error) {
	var empty Reading
	var d0Stream, d1Stream string
	var d0Audit, d1Audit bool
	if len(book.Directory) == 2 {
		d0Stream = book.Directory[0].StreamID
		d1Stream = book.Directory[1].StreamID
		if len(d0Stream) > 128 || !utf8.ValidString(d0Stream) {
			d0Stream = "__invalid__"
		}
		if len(d1Stream) > 128 || !utf8.ValidString(d1Stream) {
			d1Stream = "__invalid__"
		}
		d0Audit = book.Directory[0].Kind == nex.PacketKindAudit
		d1Audit = book.Directory[1].Kind == nex.PacketKindAudit
	}
	hRes, err := lineagecore.TryCheckPacketBookHeader(
		head != "", int64(len(book.Directory)), int64(len(book.Packets)), packetmux.MaxPackets,
		d0Stream, d1Stream, d0Audit, d1Audit,
	)
	if err != nil || !hRes.Ok {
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
	originBytes := payloads["origin"]
	canonOrigin := len(originBytes) <= 1024 && canonicalJSON(originBytes, &o)
	oRes, err := lineagecore.TryCheckOriginPayload(int64(len(originBytes)), canonOrigin, o.Authority.ID() == author.ID())
	if err != nil || !oRes.Ok {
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
