package consensus

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/consensus/internal/consensuscore"
)

func TestFariConsensusUTF8AndJSONParity(t *testing.T) {
	cases := []string{
		"",
		"plain-ascii-123",
		"catēna",
		"日本語🔥🚀",
		"line\nbreak\t\r\x00\x08\x0c\x1f",
		"<script>&\"\\'</script>",
		"sep\u2028and\u2029end",
		string([]byte{0xff, 0xfe, 'a', 0x80}), // invalid UTF-8 must match json.Marshal
		strings.Repeat("a", 1024),
		strings.Repeat("a", 1025),
		strings.Repeat("\x00", 700), // 700*6 = 4200 > 4096 Fari buffer; must fallback without truncation
	}
	for i, tc := range cases {
		got := appendJSONString(nil, tc)
		want, err := json.Marshal(tc)
		if err != nil {
			t.Fatalf("case %d: json.Marshal: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d (%q): appendJSONString=%s want=%s", i, tc, got, want)
		}
		if utf8.ValidString(tc) && len(tc) <= 1024 {
			res, fErr := consensuscore.TryFormatJsonStringAscii(tc)
			if fErr != nil {
				t.Fatalf("case %d: TryFormatJsonStringAscii trap: %v", i, fErr)
			}
			if len(want) <= 4096 {
				if !res.Ok || res.Val != string(want) {
					t.Fatalf("case %d: Fari json=%+v want=%s", i, res, want)
				}
			} else if res.Ok {
				t.Fatalf("case %d: expected overflow Err when encoded len %d > 4096, got Ok(%d)", i, len(want), len(res.Val))
			}
		}
	}
}

func TestFariConsensusCapsAtAndPastLimit(t *testing.T) {
	// Identifier caps: exact cap (128) accepted, cap+1 (129) rejected, non-ASCII UTF-8 preserved up to 128 bytes.
	if err := validateClusterID(strings.Repeat("c", MaxClusterIDLen)); err != nil {
		t.Fatalf("expected 128-byte clusterID valid, got %v", err)
	}
	if err := validateClusterID(strings.Repeat("c", MaxClusterIDLen+1)); !errors.Is(err, ErrInvalidClusterID) {
		t.Fatalf("expected ErrInvalidClusterID for 129-byte clusterID, got %v", err)
	}
	if err := validateClusterID("catēna-αβγ"); err != nil {
		t.Fatalf("expected non-ASCII clusterID valid, got %v", err)
	}
	if err := validateClusterID(strings.Repeat("é", 64)); err != nil { // 128 bytes exactly
		t.Fatalf("expected 128-byte UTF-8 clusterID valid, got %v", err)
	}
	if err := validateClusterID(strings.Repeat("é", 65)); !errors.Is(err, ErrInvalidClusterID) { // 130 bytes
		t.Fatalf("expected ErrInvalidClusterID for 130-byte UTF-8 clusterID, got %v", err)
	}

	// AuthoritySet cap: exact MaxAuthorityMembers (256) accepted, 257 rejected cleanly (no panic/drop).
	makeMembers := func(n int) []AuthorityMember {
		out := make([]AuthorityMember, n)
		for i := 0; i < n; i++ {
			seed := make([]byte, ed25519.SeedSize)
			seed[0] = byte(i)
			seed[1] = byte(i >> 8)
			priv := ed25519.NewKeyFromSeed(seed)
			out[i] = AuthorityMember{
				ID:     fmt.Sprintf("auth-%04d", i),
				PubKey: priv.Public().(ed25519.PublicKey),
			}
		}
		return out
	}
	set256, err := NewAuthoritySet(makeMembers(MaxAuthorityMembers))
	if err != nil {
		t.Fatalf("NewAuthoritySet(%d) failed: %v", MaxAuthorityMembers, err)
	}
	if set256.Len() != MaxAuthorityMembers {
		t.Fatalf("len=%d want %d", set256.Len(), MaxAuthorityMembers)
	}
	if q, err := set256.QuorumSize(QuorumBFT); err != nil || q != 171 {
		t.Fatalf("BFT quorum(256) = (%d, %v), want (171, nil)", q, err)
	}
	if f, err := set256.MaxFaults(QuorumBFT); err != nil || f != 85 {
		t.Fatalf("BFT maxFaults(256) = (%d, %v), want (85, nil)", f, err)
	}
	if _, err := NewAuthoritySet(makeMembers(MaxAuthorityMembers + 1)); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("NewAuthoritySet(%d) = %v, want ErrInvalidAuthority", MaxAuthorityMembers+1, err)
	}

	// VerifyEpochSubchainMeta cross-chunk consistency past 1024-commit chunk boundary (1026 commits).
	mkMeta := func(h, v uint64, prev, hash, cluster string) consensuscore.EpochCommitMetaInput {
		return consensuscore.EpochCommitMetaInput{
			ClusterId: cluster, QuorumMode: string(QuorumBFT), View: v, Height: h,
			PrevCommitHash: prev, CommitHash: hash, ComputedCommitHash: hash,
			ValDigest: testHash(fmt.Sprintf("val-%d", h)), PrepPhase: string(PhasePrepare),
			PrepView: v, PrepValDigest: testHash(fmt.Sprintf("val-%d", h)),
		}
	}
	prev := GenesisPrevCommitHash
	chunk1 := make([]consensuscore.EpochCommitMetaInput, 1024)
	for i := 0; i < 1024; i++ {
		h := uint64(i + 1)
		ch := testHash(fmt.Sprintf("c-%d", h))
		chunk1[i] = mkMeta(h, h, prev, ch, "cl-chunk")
		prev = ch
	}
	res1, err := consensuscore.TryVerifyEpochSubchainMeta(GenesisPrevCommitHash, 1, false, "", "", 0, chunk1)
	if err != nil || !res1.Ok {
		t.Fatalf("chunk 1 (1024 commits) failed: res=%+v err=%v", res1, err)
	}
	// Chunk 2 valid continuation (1025, 1026)
	c1025 := mkMeta(1025, 1025, prev, testHash("c-1025"), "cl-chunk")
	res2, err := consensuscore.TryVerifyEpochSubchainMeta(prev, 1025, true, "cl-chunk", string(QuorumBFT), 1024, []consensuscore.EpochCommitMetaInput{c1025})
	if err != nil || !res2.Ok {
		t.Fatalf("chunk 2 valid continuation failed: res=%+v err=%v", res2, err)
	}
	// Chunk 2 regressed view across boundary must fail closed!
	cBadView := mkMeta(1025, 1023, prev, testHash("c-1025-bad"), "cl-chunk")
	resBad, err := consensuscore.TryVerifyEpochSubchainMeta(prev, 1025, true, "cl-chunk", string(QuorumBFT), 1024, []consensuscore.EpochCommitMetaInput{cBadView})
	if err != nil || resBad.Ok || resBad.Err.Sentinel != "ErrBrokenEpochChain" {
		t.Fatalf("expected cross-chunk view regression rejected with ErrBrokenEpochChain, got res=%+v err=%v", resBad, err)
	}
}

func TestFariSignerNoArtificial1024RoundCap(t *testing.T) {
	// Verify AuthoritySigner tracks >1024 prepare slots cleanly with zero silent drops.
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	priv := ed25519.NewKeyFromSeed(seed)
	set, err := NewAuthoritySet([]AuthorityMember{{ID: "auth-1", PubKey: priv.Public().(ed25519.PublicKey)}})
	if err != nil {
		t.Fatalf("NewAuthoritySet: %v", err)
	}
	signer, err := NewAuthoritySigner(ClusterConfig{
		ClusterID: "cl-cap", Mode: QuorumMajority, Authorities: set, InitialView: 1,
	}, "auth-1", priv)
	if err != nil {
		t.Fatalf("NewAuthoritySigner: %v", err)
	}
	ts := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	for v := uint64(1); v <= 1030; v++ {
		p, err := SignProposal(priv, Proposal{
			ClusterID: "cl-cap", QuorumMode: QuorumMajority, View: v, Height: 1,
			PrevCommitHash: GenesisPrevCommitHash, StateRoot: testHash("sr"), PayloadHash: testHash("pl"),
			TimestampUTC: ts, ProposerID: "auth-1",
		})
		if err != nil {
			t.Fatalf("SignProposal(%d): %v", v, err)
		}
		if _, err := signer.VotePrepare(p); err != nil {
			t.Fatalf("VotePrepare(%d): %v", v, err)
		}
	}
	// Attempting to equivocate at view 1030 MUST still be rejected with ErrEquivocation.
	pConflict, err := SignProposal(priv, Proposal{
		ClusterID: "cl-cap", QuorumMode: QuorumMajority, View: 1030, Height: 1,
		PrevCommitHash: GenesisPrevCommitHash, StateRoot: testHash("sr-other"), PayloadHash: testHash("pl-other"),
		TimestampUTC: ts, ProposerID: "auth-1",
	})
	if err != nil {
		t.Fatalf("SignProposal conflict: %v", err)
	}
	if _, err := signer.VotePrepare(pConflict); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("expected ErrEquivocation at view 1030, got %v", err)
	}
}

func TestFariConsensusIssue163DistinctSeqItemBounds(t *testing.T) {
	// Issue #163 regression: Seq<Utf8<0,1024>,0,512> (TryValidateAuthorityIds) vs
	// Seq<Utf8<0,128>,0,512> (TryCheckQcSigners) must NOT share one item validator.
	s128 := strings.Repeat("a", 128)
	s129 := strings.Repeat("a", 129)
	s1024 := strings.Repeat("a", 1024)
	s1025 := strings.Repeat("a", 1025)

	// ValidateAuthorityIds accepts a 1024-byte string at the Fari boundary (returning domain ErrInvalidAuthority, not a validator trap)
	// and traps on 1025 bytes.
	if res, err := consensuscore.TryValidateAuthorityIds([]string{s1024}); err != nil || res.Ok {
		t.Fatalf("TryValidateAuthorityIds(1024): expected domain Err without validator trap, got res=%+v err=%v", res, err)
	}
	if _, err := consensuscore.TryValidateAuthorityIds([]string{s1025}); err == nil {
		t.Fatalf("TryValidateAuthorityIds(1025): expected Fari validator error")
	}

	// ValidateQcSignersOrder enforces 128-byte item cap on signer_ids: 128 accepted, 129 rejected by validator.
	if res, err := consensuscore.TryValidateQcSignersOrder([]string{s128}, string(QuorumMajority), []string{s128}); err != nil || !res.Ok {
		t.Fatalf("TryValidateQcSignersOrder(128): expected Ok, got res=%+v err=%v", res, err)
	}
	if _, err := consensuscore.TryValidateQcSignersOrder([]string{s128}, string(QuorumMajority), []string{s129}); err == nil {
		t.Fatalf("TryValidateQcSignersOrder(129): expected Fari validator error for >128 byte signer_id")
	}
}

func FuzzFariConsensusJSONAndQuorumParity(f *testing.F) {
	f.Add("plain", int64(4))
	f.Add("catēna\x08\x0c<>&\"\n\\", int64(7))
	f.Add("🔥\u2028\u2029日本語", int64(256))
	f.Add(string([]byte{0xff, 0x80, 'x'}), int64(1))
	f.Add(strings.Repeat("\x00", 700), int64(0))
	f.Fuzz(func(t *testing.T, s string, n int64) {
		got := appendJSONString(nil, s)
		want, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("JSON parity mismatch for %q: got=%s want=%s", s, got, want)
		}
		if n > 0 && n <= 100000 {
			qBFT, err := QuorumSizeFor(int(n), QuorumBFT)
			if err != nil {
				t.Fatalf("QuorumSizeFor BFT(%d): %v", n, err)
			}
			fBFT, err := MaxFaultsFor(int(n), QuorumBFT)
			if err != nil {
				t.Fatalf("MaxFaultsFor BFT(%d): %v", n, err)
			}
			// Independent mathematical BFT quorum intersection + liveness invariants:
			if 2*qBFT-int(n) <= fBFT || int(n)-fBFT > qBFT || qBFT > int(n) || 3*fBFT >= int(n) {
				t.Fatalf("BFT invariant broken for n=%d: q=%d f=%d", n, qBFT, fBFT)
			}
			qMaj, err := QuorumSizeFor(int(n), QuorumMajority)
			if err != nil {
				t.Fatalf("QuorumSizeFor Majority(%d): %v", n, err)
			}
			fMaj, err := MaxFaultsFor(int(n), QuorumMajority)
			if err != nil {
				t.Fatalf("MaxFaultsFor Majority(%d): %v", n, err)
			}
			if 2*qMaj <= int(n) || qMaj > int(n) || int(n)-fMaj != qMaj {
				t.Fatalf("Majority invariant broken for n=%d: q=%d f=%d", n, qMaj, fMaj)
			}
		} else if n <= 0 && n > -10000 {
			if _, err := QuorumSizeFor(int(n), QuorumBFT); !errors.Is(err, ErrEmptyAuthoritySet) {
				t.Fatalf("expected ErrEmptyAuthoritySet for n=%d, got %v", n, err)
			}
		}
	})
}
