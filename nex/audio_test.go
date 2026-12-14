package nex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustAudioReceiver(tb testing.TB, pub Public, track AudioTrack) *AudioReceiver {
	tb.Helper()
	r, err := NewAudioReceiver(pub, track)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

func mustAudioFrame(tb testing.TB, id Identity, track AudioTrack, seq uint64) SignedPacket {
	tb.Helper()
	pkt, err := SignAudioFrame(id, track, seq, []byte{0x12, 0x34}, pktBaseTime())
	if err != nil {
		tb.Fatal(err)
	}
	return pkt
}

func TestAudioStreamID(t *testing.T) {
	track := AudioTrack{"room", "track", 24000}
	id, err := track.StreamID("author")
	if err != nil || id != "e8d4bd06af25bf9ceaaa2ba60e79e88192769126bb789c32bf6659030c049bf9" {
		t.Fatalf("unexpected stream ID %q, err=%v", id, err)
	}
	for _, other := range []AudioTrack{
		{"roomt", "rack", 24000},
		{"room", "track", 48000},
		{"another", "track", 24000},
		{"room", "new", 24000},
	} {
		if got, err := other.StreamID("author"); err != nil || got == id {
			t.Fatalf("track %+v returned %q, err=%v", other, got, err)
		}
	}
	if got, err := track.StreamID("other"); err != nil || got == id {
		t.Fatalf("changed speaker returned %q, err=%v", got, err)
	}
	for _, bad := range []string{"", "\xff", "a b", "a\x00b", strings.Repeat("x", 129)} {
		for _, invalid := range []AudioTrack{{bad, "track", 24000}, {"room", bad, 24000}} {
			if _, err := invalid.StreamID("author"); !errors.Is(err, ErrPacketStream) {
				t.Fatalf("invalid track %#v: %v", invalid, err)
			}
		}
		if _, err := track.StreamID(bad); !errors.Is(err, ErrPacketStream) {
			t.Fatalf("invalid author %q: %v", bad, err)
		}
	}
}

func TestAudioFrameRoundTrip(t *testing.T) {
	a := pktNewActor(t)
	now := pktBaseTime().In(time.FixedZone("local", -8*3600))
	for _, rate := range []uint32{16000, 24000, 48000} {
		track := AudioTrack{"room", "epoch-1", rate}
		receiver := mustAudioReceiver(t, a.pub, track)
		streamID, err := track.StreamID(a.pub.ID())
		if err != nil {
			t.Fatal(err)
		}
		anchor, err := PacketGenesisHash(streamID, PacketKindAudio, a.pub.ID())
		if err != nil {
			t.Fatal(err)
		}
		for seq, size := range []int{int(rate/50) * 2, 2} {
			pcm := pktDeterministicPayload(size, byte(seq))
			pkt, err := SignAudioFrame(a.id, track, uint64(seq), pcm, now)
			if err != nil {
				t.Fatal(err)
			}
			pcm[0] ^= 1
			wire, err := json.Marshal(pkt)
			if err != nil {
				t.Fatal(err)
			}
			var got SignedPacket
			if err := json.Unmarshal(wire, &got); err != nil {
				t.Fatal(err)
			}
			if got.Kind != PacketKindAudio || got.Version != PacketVersionV1 || got.TotalPackets != 0 ||
				got.StreamID != streamID || got.PrevPacketHash != anchor || got.Seq != uint64(seq) ||
				got.CreatedAtUTC != now.UTC().Format(time.RFC3339Nano) || got.AuthorID != a.pub.ID() {
				t.Fatalf("incorrect frame metadata: %+v", got)
			}
			if err := VerifyPacket(a.pub, got); err != nil {
				t.Fatal(err)
			}
			out, err := receiver.Accept(got)
			if err != nil || !bytes.Equal(out, pktDeterministicPayload(size, byte(seq))) {
				t.Fatalf("frame size %d at %d Hz: %v", size, rate, err)
			}
			out[0] ^= 1
			if err := VerifyPacket(a.pub, got); err != nil {
				t.Fatalf("receiver exposed packet backing storage: %v", err)
			}
		}
	}
}

func TestAudioInvalidInputs(t *testing.T) {
	a := pktNewActor(t)
	track := AudioTrack{"room", "epoch", 16000}
	for _, size := range []int{0, 1, 3, 642} {
		if _, err := SignAudioFrame(a.id, track, 0, make([]byte, size), pktBaseTime()); !errors.Is(err, ErrPacket) {
			t.Fatalf("invalid frame size %d: %v", size, err)
		}
	}
	pcm := []byte{0, 0}
	if _, err := SignAudioFrame(a.id, track, MaxPacketStreamPackets, pcm, pktBaseTime()); !errors.Is(err, ErrPacketSeq) {
		t.Fatalf("sequence limit: %v", err)
	}
	if _, err := SignAudioFrame(Identity{}, track, 0, pcm, pktBaseTime()); !errors.Is(err, ErrPacketSignature) {
		t.Fatalf("empty signing key: %v", err)
	}
	if _, err := NewAudioReceiver(Public{}, track); !errors.Is(err, ErrPacketSignature) {
		t.Fatalf("empty verification key: %v", err)
	}
	track.Rate = 44100
	if _, err := NewAudioReceiver(a.pub, track); !errors.Is(err, ErrPacketStream) {
		t.Fatalf("unsupported receive rate: %v", err)
	}
	if _, err := SignAudioFrame(a.id, track, 0, pcm, pktBaseTime()); !errors.Is(err, ErrPacketStream) {
		t.Fatalf("unsupported send rate: %v", err)
	}
}

func TestAudioRejectsMisroutingAndForgeriesBeforeAdvancing(t *testing.T) {
	a, other := pktNewActor(t), pktNewActor(t)
	track := AudioTrack{"room", "epoch", 16000}
	r := mustAudioReceiver(t, a.pub, track)
	reject := func(pkt SignedPacket, want error) {
		t.Helper()
		if pcm, err := r.Accept(pkt); pcm != nil || !errors.Is(err, want) {
			t.Fatalf("rejected frame returned %d bytes, err=%v, want %v", len(pcm), err, want)
		}
	}
	for _, different := range []AudioTrack{
		{"other", track.Track, track.Rate},
		{track.Room, "reset", track.Rate},
		{track.Room, track.Track, 48000},
	} {
		reject(mustAudioFrame(t, a.id, different, 100), ErrPacketStream)
	}
	reject(mustAudioFrame(t, other.id, track, 100), ErrPacketStream)
	frame := mustAudioFrame(t, a.id, track, 100)
	forged := pktCopyPacket(frame)
	forged.PayloadBytes[0] ^= 1
	reject(forged, ErrPacketPayloadDigest)
	forged = pktCopyPacket(frame)
	forged.Seq++
	reject(forged, ErrPacketSignature)
	forged = pktCopyPacket(frame)
	forged.CreatedAtUTC = pktBaseTime().Add(time.Second).Format(time.RFC3339Nano)
	reject(forged, ErrPacketSignature)
	forged = pktCopyPacket(frame)
	forged.Signature[0] ^= 1
	reject(forged, ErrPacketSignature)

	// Even otherwise valid v1 packets must satisfy the audio profile.
	resign := func(id Identity, pkt SignedPacket, want error) {
		t.Helper()
		pkt.AuthorID, pkt.PayloadSHA256 = "", ""
		signed, err := SignPacket(id, pkt)
		if err != nil {
			t.Fatal(err)
		}
		reject(signed, want)
	}
	resign(other.id, frame, ErrPacketSignature)
	bad := frame
	bad.TotalPackets = 101
	resign(a.id, bad, ErrPacketStream)
	bad = frame
	bad.Kind = PacketKindWork
	resign(a.id, bad, ErrPacketKind)
	bad = frame
	bad.PrevPacketHash = strings.Repeat("0", 64)
	resign(a.id, bad, ErrPacketPrevHash)
	bad = frame
	for _, size := range []int{0, 1, 642} {
		bad.PayloadBytes = make([]byte, size)
		resign(a.id, bad, ErrPacket)
	}
	if _, err := r.Accept(mustAudioFrame(t, a.id, track, 0)); err != nil {
		t.Fatalf("rejected frames advanced replay window: %v", err)
	}
}

func TestAudioReplayWindow(t *testing.T) {
	a := pktNewActor(t)
	track := AudioTrack{"room", "epoch", 24000}
	r := mustAudioReceiver(t, a.pub, track)
	const last = MaxPacketStreamPackets - 1
	for _, tc := range []struct {
		seq  uint64
		want error
	}{
		{0, nil}, {0, ErrPacketSeq}, {2, nil}, {1, nil}, {1, ErrPacketSeq},
		{68, nil}, {5, nil}, {4, ErrPacketSeq}, {68, ErrPacketSeq},
		{last, nil}, {last - 63, nil}, {last - 64, ErrPacketSeq}, {last, ErrPacketSeq},
	} {
		_, err := r.Accept(mustAudioFrame(t, a.id, track, tc.seq))
		if !errors.Is(err, tc.want) {
			t.Fatalf("seq=%d: got %v, want %v", tc.seq, err, tc.want)
		}
	}
}

func TestAudioConcurrentListeners(t *testing.T) {
	a := pktNewActor(t)
	track := AudioTrack{"room", "epoch", 48000}
	pkt := mustAudioFrame(t, a.id, track, 9)
	for range 3 {
		pub := clonePublic(a.pub)
		r := mustAudioReceiver(t, pub, track)
		pub.Signing[0] ^= 1
		const deliveries = 16
		results := make(chan error, deliveries)
		var group sync.WaitGroup
		for range deliveries {
			group.Go(func() {
				_, err := r.Accept(pkt)
				results <- err
			})
		}
		group.Wait()
		close(results)
		accepted := 0
		for err := range results {
			if err == nil {
				accepted++
			} else if !errors.Is(err, ErrPacketSeq) {
				t.Fatal(err)
			}
		}
		if accepted != 1 {
			t.Fatalf("listener accepted %d copies", accepted)
		}
	}
}

func BenchmarkAudioFrame(b *testing.B) {
	a := pktNewActor(b)
	track := AudioTrack{"room", "epoch", 48000}
	pcm := make([]byte, 2*track.Rate/50)
	for _, count := range []int{0, 1, 3} {
		b.Run(fmt.Sprintf("listeners=%d", count), func(b *testing.B) {
			listeners := make([]*AudioReceiver, count)
			b.ReportAllocs()
			b.SetBytes(int64(len(pcm)))
			var seq uint64
			for b.Loop() {
				if seq == 0 {
					for i := range listeners {
						listeners[i] = mustAudioReceiver(b, a.pub, track)
					}
				}
				pkt, err := SignAudioFrame(a.id, track, seq, pcm, pktBaseTime())
				if err != nil {
					b.Fatal(err)
				}
				for _, r := range listeners {
					if _, err := r.Accept(pkt); err != nil {
						b.Fatal(err)
					}
				}
				seq = (seq + 1) % MaxPacketStreamPackets
			}
		})
	}
}
