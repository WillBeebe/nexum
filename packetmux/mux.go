// Package packetmux interleaves independently signed finite Nexum streams.
// Receivers authorize the entire transfer by pinning a directory fingerprint.
// Payloads are withheld until every stream has verified. Supply confidentiality
// separately, for example with an accepted encrypted circuit.
package packetmux

import (
	"bytes"
	"errors"
	"github.com/WillBeebe/nexum/v3/nex"
	"maps"
	"slices"
	"sync"
	"time"
)

const MaxStreams = 64
const MaxBytes = 16 << 20
const MaxPackets = 16384

var ErrInvalid = errors.New("packetmux: invalid or unexpected stream")
var ErrIncomplete = errors.New("packetmux: transfer incomplete")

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
	if len(streams) < 1 || len(streams) > MaxStreams || chunk <= 0 || chunk > nex.MaxPacketPayloadBytes {
		return nil, nil, ErrInvalid
	}
	var manifests Directory
	var pending [][]nex.SignedPacket
	total, count := 0, 0
	for _, name := range slices.Sorted(maps.Keys(streams)) {
		item := streams[name]
		if len(item.Body) == 0 || len(item.Body) > MaxBytes-total {
			return nil, nil, ErrInvalid
		}
		total += len(item.Body)
		count += (len(item.Body)-1)/chunk + 1
		if count > MaxPackets {
			return nil, nil, ErrInvalid
		}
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
	packets := make([]nex.SignedPacket, 0, count)
	for index := 0; len(packets) < count; index++ {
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
	if len(d) == 0 || len(d) > MaxStreams || author.Validate() != nil {
		return nil, ErrInvalid
	}
	var bytes, packets uint64
	for i, m := range d {
		if m.TotalBytes == 0 || m.TotalBytes > MaxBytes-bytes || m.TotalPackets == 0 || m.TotalPackets > MaxPackets-packets || len(m.StreamID) > 128 || m.Summary != "" || len(m.Signature) != 64 || len(m.MerkleRoot) > 64 || len(m.AuthorID) > 64 || !m.Kind.Valid() || i > 0 && m.StreamID <= d[i-1].StreamID {
			return nil, ErrInvalid
		}
		bytes += m.TotalBytes
		packets += m.TotalPackets
	}
	if d.ID() != expected {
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
	if len(r.streams) == 0 {
		return nil, ErrInvalid
	}
	for _, v := range r.streams {
		if !v.Complete() {
			return nil, ErrIncomplete
		}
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
