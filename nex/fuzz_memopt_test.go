package nex

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func FuzzProtocolHashAndValidateStoreID(f *testing.F) {
	valid64 := strings.Repeat("0123456789abcdef", 4)
	upper64 := strings.Repeat("0123456789ABCDEF", 4)
	f.Add(valid64)
	f.Add(upper64)
	f.Add("")
	f.Add(valid64[:63])
	f.Add(valid64 + "0")
	f.Add("zzzz" + valid64[4:])
	f.Add(" " + valid64[:63])
	f.Fuzz(func(t *testing.T, s string) {
		got := protocolHash(s)
		want := len(s) == 64 && strings.ToLower(s) == s
		if want {
			if _, err := hex.DecodeString(s); err != nil {
				want = false
			}
		}
		if got != want {
			t.Fatalf("protocolHash(%q) = %v, want %v", s, got, want)
		}
		err := validateStoreID(s)
		if (err == nil) != want {
			t.Fatalf("validateStoreID(%q) err=%v, wantValid=%v", s, err, want)
		}
	})
}

func FuzzMemCompactLogFrame(f *testing.F) {
	hex64 := strings.Repeat("a1b2c3d4", 8)
	seedFrames := []shardLogFrame{
		{
			Version: 1, Shard: 0, Seq: 1, Kind: shardedFrameOpPut,
			Tasks: []ShardedTask{
				{ID: "t-001", GoalID: hex64, Purpose: "alpha", Scope: "s1", State: ShardedTaskReady, CreatedSeq: 1},
				{ID: "t-002", GoalID: hex64, Purpose: "beta", Scope: "s1", Dependencies: []string{"t-001"}, State: ShardedTaskPending, CreatedSeq: 2},
			},
		},
		{
			Version: 1, Shard: 7, Seq: 2, Kind: shardedFrameOpDeq,
			TaskIDs: []string{"t-001", "t-002"},
		},
		{
			Version: 1, Shard: 7, Seq: 3, Kind: shardedFrameOpDone,
			Completions: []ShardedTaskCompletion{
				{TaskID: "t-001", Outcome: TaskAccepted, ResultDigest: hex64},
				{TaskID: "t-002", Outcome: TaskRejected, ResultDigest: "non-hex-digest"},
			},
		},
	}
	for _, fr := range seedFrames {
		if raw, err := encodeMemCompactLogFrame(fr); err == nil {
			f.Add(raw)
		}
	}
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0xff})

	f.Fuzz(func(t *testing.T, raw []byte) {
		decoded, err := decodeMemCompactLogFrame(raw)
		if err != nil {
			return
		}
		reencoded, err := encodeMemCompactLogFrame(decoded)
		if err != nil {
			t.Fatalf("encodeMemCompactLogFrame failed after valid decode: %v", err)
		}
		decoded2, err := decodeMemCompactLogFrame(reencoded)
		if err != nil {
			t.Fatalf("second decodeMemCompactLogFrame failed: %v", err)
		}
		reencoded2, err := encodeMemCompactLogFrame(decoded2)
		if err != nil {
			t.Fatalf("second encodeMemCompactLogFrame failed: %v", err)
		}
		if !bytes.Equal(reencoded, reencoded2) {
			t.Fatalf("non-idempotent log frame round-trip: len %d vs %d", len(reencoded), len(reencoded2))
		}
	})
}

func FuzzMemCompactSnapshot(f *testing.F) {
	hex64 := strings.Repeat("deadbeef", 8)
	seed := shardSnapshot{
		Version: 1, Shard: 0, CompactedSeq: 42,
		Tasks: []ShardedTask{
			{ID: "task-0001", GoalID: hex64, Purpose: "p1", Scope: "sc", State: ShardedTaskCompleted, Outcome: TaskAccepted, ResultDigest: hex64, CreatedSeq: 1},
			{ID: "task-0002", GoalID: hex64, Purpose: "p2", Scope: "sc", Dependencies: []string{"task-0001"}, State: ShardedTaskReady, CreatedSeq: 2},
		},
	}
	if raw, err := encodeMemCompactSnapshot(seed); err == nil {
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42, 0xff})

	f.Fuzz(func(t *testing.T, raw []byte) {
		snap, err := decodeMemCompactSnapshot(raw)
		if err == nil {
			reencoded, err := encodeMemCompactSnapshot(snap)
			if err != nil {
				t.Fatalf("encodeMemCompactSnapshot failed after valid decode: %v", err)
			}
			snap2, err := decodeMemCompactSnapshot(reencoded)
			if err != nil {
				t.Fatalf("second decodeMemCompactSnapshot failed: %v", err)
			}
			reencoded2, err := encodeMemCompactSnapshot(snap2)
			if err != nil {
				t.Fatalf("second encodeMemCompactSnapshot failed: %v", err)
			}
			if !bytes.Equal(reencoded, reencoded2) {
				t.Fatalf("non-idempotent snapshot round-trip: len %d vs %d", len(reencoded), len(reencoded2))
			}
			// Cold decoder must also succeed without panic when shard==0 and shardCount==1.
			if snap.Shard == 0 {
				if _, err := decodeMemCompactSnapshotCold(reencoded, 0, 1, int64(len(reencoded))); err != nil {
					t.Fatalf("decodeMemCompactSnapshotCold rejected canonical reencoded snapshot: %v", err)
				}
			} else {
				_, _ = decodeMemCompactSnapshotCold(reencoded, snap.Shard, snap.Shard+1, int64(len(reencoded)))
			}
		} else {
			// Ensure cold decoder never panics on arbitrary malformed bytes.
			_, _ = decodeMemCompactSnapshotCold(raw, 0, 1, int64(len(raw)))
		}
	})
}
