package nex

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"sync"
	"time"
)

const (
	audioTrackDomain     = "nexum/audio/pcm16le/mono/20ms/v1\x00"
	audioFramesPerSecond = 50
)

// AudioTrack describes one speaker's mono signed 16-bit little-endian PCM.
// Agree on the room, rate and a fresh track ID before sending any frames.
// Rotate Track before resetting Seq or reaching MaxPacketStreamPackets.
type AudioTrack struct {
	Room  string `json:"room"`
	Track string `json:"track"`
	Rate  uint32 `json:"rate"` // 16000, 24000 or 48000 Hz
}

// StreamID binds the negotiated format, room, track and author to every frame.
// The SHA-256 input is audioTrackDomain, NUL-terminated room, track and author
// identifiers (UTF-8), then the rate as an unsigned big-endian 32-bit integer.
func (t AudioTrack) StreamID(authorID string) (string, error) {
	const hint = "provide 1..128 bytes without whitespace or control characters"
	if err := validateAccordIDField(ErrPacketStream, "room", t.Room, hint); err != nil {
		return "", err
	}
	if err := validateAccordIDField(ErrPacketStream, "track", t.Track, hint); err != nil {
		return "", err
	}
	if err := validateAccordIDField(ErrPacketStream, "author_id", authorID, hint); err != nil {
		return "", err
	}
	switch t.Rate {
	case 16000, 24000, 48000:
	default:
		return "", newValidationError(ErrPacketStream, "rate", "unsupported audio sample rate", "use 16000, 24000 or 48000 Hz")
	}
	input := []byte(audioTrackDomain + t.Room + "\x00" + t.Track + "\x00" + authorID + "\x00")
	sum := sha256.Sum256(binary.BigEndian.AppendUint32(input, t.Rate))
	return hex.EncodeToString(sum[:]), nil
}

func (t AudioTrack) binding(authorID string) (streamID, anchor string, err error) {
	streamID, err = t.StreamID(authorID)
	if err != nil {
		return "", "", err
	}
	// Every live audio frame points directly to genesis. A missing frame
	// must never hold up verification of the next one.
	anchor, err = PacketGenesisHash(streamID, PacketKindAudio, authorID)
	return streamID, anchor, err
}

func validateAudioPCM(rate uint32, pcm []byte) error {
	if len(pcm) == 0 || len(pcm)%2 != 0 || len(pcm) > int(rate/audioFramesPerSecond)*2 {
		return newValidationError(ErrPacket, "payload_bytes", "invalid audio frame size", "provide 1..rate/50 whole PCM16 samples")
	}
	return nil
}

// SignAudioFrame signs one 20 ms slot, allowing a short final frame. Sequence
// numbers start at zero. The slot starts at sample seq*(track.Rate/50) on this
// track, independently of the signed wall-clock timestamp.
func SignAudioFrame(author Identity, track AudioTrack, seq uint64, pcm []byte, now time.Time) (SignedPacket, error) {
	pub, err := author.Public()
	if err != nil {
		return SignedPacket{}, newValidationError(ErrPacketSignature, "author", err.Error(), "provide a valid signing identity")
	}
	streamID, anchor, err := track.binding(pub.ID())
	if err != nil {
		return SignedPacket{}, err
	}
	if err := validateAudioPCM(track.Rate, pcm); err != nil {
		return SignedPacket{}, err
	}
	return SignPacket(author, SignedPacket{
		Version:        PacketVersionV1,
		StreamID:       streamID,
		Kind:           PacketKindAudio,
		Seq:            seq,
		TotalPackets:   0,
		PrevPacketHash: anchor,
		PayloadBytes:   pcm,
		CreatedAtUTC:   now.UTC().Format(time.RFC3339Nano),
	})
}

// AudioReceiver verifies one speaker's track. It is safe for concurrent use.
// Keep the receiver for the track's lifetime. A new receiver starts with an
// empty replay window and cannot detect frames accepted by a previous one.
type AudioReceiver struct {
	pub              Public
	streamID, anchor string
	rate             uint32

	mu      sync.Mutex
	highest uint64
	seen    uint64 // bit i represents highest-i
}

// NewAudioReceiver pins the speaker's trusted key and track for one listener.
func NewAudioReceiver(pub Public, track AudioTrack) (*AudioReceiver, error) {
	if err := pub.Validate(); err != nil {
		return nil, newValidationError(ErrPacketSignature, "public_key", err.Error(), "provide the speaker's public key")
	}
	streamID, anchor, err := track.binding(pub.ID())
	if err != nil {
		return nil, err
	}
	return &AudioReceiver{pub: clonePublic(pub), streamID: streamID, anchor: anchor, rate: track.Rate}, nil
}

// Accept returns a private copy of the verified PCM in arrival order. It
// rejects duplicates and frames 64 or more slots behind the highest verified
// sequence. Use pkt.Seq for playout and enforce local deadlines separately.
func (r *AudioReceiver) Accept(pkt SignedPacket) ([]byte, error) {
	if r == nil || r.streamID == "" || pkt.StreamID != r.streamID || pkt.TotalPackets != 0 {
		return nil, ErrPacketStream
	}
	if pkt.Kind != PacketKindAudio {
		return nil, ErrPacketKind
	}
	if pkt.PrevPacketHash != r.anchor {
		return nil, ErrPacketPrevHash
	}
	if err := validateAudioPCM(r.rate, pkt.PayloadBytes); err != nil {
		return nil, err
	}
	if err := VerifyPacket(r.pub, pkt); err != nil {
		return nil, err
	}

	// Only authenticated frames can advance the window. Shifting by 64
	// or more clears the mask in one operation even after a long gap.
	r.mu.Lock()
	defer r.mu.Unlock()
	if pkt.Seq > r.highest {
		r.seen <<= pkt.Seq - r.highest
		r.highest = pkt.Seq
	}
	age := r.highest - pkt.Seq
	bit := uint64(1) << age
	if age >= 64 || r.seen&bit != 0 {
		return nil, ErrPacketSeq
	}
	r.seen |= bit
	return slices.Clone(pkt.PayloadBytes), nil
}
