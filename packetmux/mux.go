// Package packetmux interleaves independently signed finite Nexum streams.
// Receivers authorize the entire transfer by pinning a directory fingerprint.
// Payloads are withheld until every stream has verified. Supply confidentiality
// separately, for example with an accepted encrypted circuit.
package packetmux

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/packetmux/internal/packetmuxcore"
)

const MaxStreams = 64
const MaxBytes = 16 << 20
const MaxPackets = 16384

var ErrInvalid = errors.New("packetmux: invalid or unexpected stream")
var ErrIncomplete = errors.New("packetmux: transfer incomplete")

func mapMuxErr(code string) error {
	if code == "ErrIncomplete" {
		return ErrIncomplete
	}
	return ErrInvalid
}

type Stream struct {
	Kind nex.PacketKind
	Body []byte
}
type Directory []nex.PacketManifest

func (d Directory) ID() string {
	return nex.Hash(struct {
		Domain  string
		Streams Directory
	}{"nex.packetmux/v1", d})
}

// Pack signs each input on its own stream and emits packets in round-robin
// order. Stream IDs must be unique within one transfer.
func Pack(key nex.Identity, streams map[string]Stream, chunk int, at time.Time) (Directory, []nex.SignedPacket, error) {
	preRes, err := packetmuxcore.TryCheckPackPre(int64(len(streams)), MaxStreams, int64(chunk), nex.MaxPacketPayloadBytes)
	if err != nil || !preRes.Ok {
		return nil, nil, ErrInvalid
	}
	var manifests Directory
	var pending [][]nex.SignedPacket
	var total, count int64
	for _, name := range slices.Sorted(maps.Keys(streams)) {
		item := streams[name]
		sRes, err := packetmuxcore.TryStepPackStream(int64(len(item.Body)), total, count, int64(chunk), MaxBytes, MaxPackets)
		if err != nil || !sRes.Ok {
			return nil, nil, ErrInvalid
		}
		total, count = sRes.Val.F0, sRes.Val.F1
		b, err := nex.BuildPacketStream(key, name, item.Kind, item.Body, chunk, at)
		if err != nil {
			return nil, nil, err
		}
		m, err := b.Manifest("")
		if err != nil {
			return nil, nil, err
		}
		manifests = append(manifests, m)
		pending = append(pending, b.Packets())
	}
	packets := make([]nex.SignedPacket, 0, int(count))
	for index := 0; len(packets) < int(count); index++ {
		for _, stream := range pending {
			if index < len(stream) {
				packets = append(packets, stream[index])
			}
		}
	}
	return manifests, packets, nil
}

type Receiver struct {
	mu      sync.Mutex
	streams map[string]*nex.PacketStreamVerifier
}

func New(author nex.Public, expected string, d Directory) (*Receiver, error) {
	entries := make([]packetmuxcore.ManifestEntry, len(d))
	for i, m := range d {
		entries[i] = packetmuxcore.ManifestEntry{
			StreamId:     m.StreamID,
			TotalBytes:   m.TotalBytes,
			TotalPackets: m.TotalPackets,
			SummaryEmpty: m.Summary == "",
			SigLen:       int64(len(m.Signature)),
			MerkleLen:    int64(len(m.MerkleRoot)),
			AuthorIdLen:  int64(len(m.AuthorID)),
			KindValid:    m.Kind.Valid(),
		}
	}
	vRes, err := packetmuxcore.TryValidateDirectory(
		author.Validate() == nil, entries, d.ID() == expected, MaxStreams, MaxBytes, MaxPackets,
	)
	if err != nil || !vRes.Ok {
		return nil, ErrInvalid
	}
	r := &Receiver{streams: make(map[string]*nex.PacketStreamVerifier, len(d))}
	for _, m := range d {
		v, err := nex.NewPacketStreamVerifierFromManifest(author, m)
		if err != nil {
			return nil, err
		}
		r.streams[m.StreamID] = v
	}
	return r, nil
}

// Accept preserves the exact order within each stream. An invalid packet
// produces no bytes. A sender can resume with the first missing sequence.
func (r *Receiver) Accept(p nex.SignedPacket) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.streams[p.StreamID]
	if v == nil {
		return ErrInvalid
	}
	return v.VerifyNext(p)
}
func (r *Receiver) Missing() map[string][]nex.PacketSeqRange {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string][]nex.PacketSeqRange{}
	for k, v := range r.streams {
		if !v.Complete() {
			out[k] = v.MissingRanges()
		}
	}
	return out
}
func (r *Receiver) ReadAll() (map[string][]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	allComplete := true
	for _, v := range r.streams {
		if !v.Complete() {
			allComplete = false
			break
		}
	}
	rRes, err := packetmuxcore.TryCheckReadAllReady(int64(len(r.streams)), allComplete)
	if err != nil {
		return nil, ErrInvalid
	}
	if !rRes.Ok {
		return nil, mapMuxErr(rRes.Err)
	}
	out := make(map[string][]byte, len(r.streams))
	for k, v := range r.streams {
		var b bytes.Buffer
		if _, err := v.Reassemble(&b); err != nil {
			return nil, err
		}
		out[k] = b.Bytes()
	}
	return out, nil
}
