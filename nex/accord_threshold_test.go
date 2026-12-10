package nex

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

type thresholdTestParty struct {
	id  Identity
	pub Public
}

func newThresholdTestParty(t *testing.T) thresholdTestParty {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("id.Public: %v", err)
	}
	return thresholdTestParty{id: id, pub: pub}
}

func thresholdSubsets(n, k int) [][]int {
	var out [][]int
	cur := make([]int, 0, k)
	var rec func(start int)
	rec = func(start int) {
		if len(cur) == k {
			cp := make([]int, k)
			copy(cp, cur)
			out = append(out, cp)
			return
		}
		for i := start; i <= n-(k-len(cur))+1; i++ {
			cur = append(cur, i)
			rec(i + 1)
			cur = cur[:len(cur)-1]
		}
	}
	rec(1)
	return out
}

func resignThresholdPartial(t *testing.T, p ThresholdPartialDecryption, auth Identity) ThresholdPartialDecryption {
	t.Helper()
	msg, err := thresholdPartialSignBytes(p)
	if err != nil {
		t.Fatalf("thresholdPartialSignBytes: %v", err)
	}
	p.Signature = ed25519.Sign(auth.Signing, msg)
	return p
}

func resignThresholdBallot(t *testing.T, b ThresholdSealedBallot, voter Identity) ThresholdSealedBallot {
	t.Helper()
	msg, err := thresholdBallotSignBytes(b)
	if err != nil {
		t.Fatalf("thresholdBallotSignBytes: %v", err)
	}
	b.Signature = ed25519.Sign(voter.Signing, msg)
	return b
}

type sharedThresholdKeyFixture struct {
	once        sync.Once
	authorities []thresholdTestParty
	pk          *he.ThresholdPublicKey
	shareBytes  [][]byte
	err         error
}

var (
	sharedThresh2of3Fixture sharedThresholdKeyFixture
	sharedThresh3of5Fixture sharedThresholdKeyFixture
)

func initSharedThresholdFixture(f *sharedThresholdKeyFixture, bits, threshold, total int) error {
	f.once.Do(func() {
		parties := make([]thresholdTestParty, total)
		pubs := make([]Public, total)
		for i := 0; i < total; i++ {
			id, err := NewIdentity()
			if err != nil {
				f.err = err
				return
			}
			pub, err := id.Public()
			if err != nil {
				f.err = err
				return
			}
			parties[i] = thresholdTestParty{id: id, pub: pub}
			pubs[i] = pub
		}
		dist, err := NewThresholdKeyDistribution(bits, threshold, pubs)
		if err != nil {
			f.err = err
			return
		}
		shareBytes := make([][]byte, total)
		for i, p := range parties {
			sh, ok := dist.TakeShare(p.pub.ID())
			if !ok || sh == nil {
				f.err = fmt.Errorf("missing share %d", i+1)
				return
			}
			shareBytes[i] = sh.ExportShareBytes()
			sh.Wipe()
		}
		f.authorities = parties
		f.pk = dist.PublicKey
		f.shareBytes = shareBytes
	})
	return f.err
}

func cloneThresholdDistForPubs(tb testing.TB, pk *he.ThresholdPublicKey, shareBytes [][]byte, authPubs []Public) *ThresholdKeyDistribution {
	tb.Helper()
	clonedPK := pk.Clone()
	roster := make([]ThresholdAuthority, len(authPubs))
	shareMap := make(map[string]*he.ThresholdKeyShare, len(authPubs))
	for i, pub := range authPubs {
		actor := pub.ID()
		roster[i] = ThresholdAuthority{
			Index:  i + 1,
			Actor:  actor,
			Public: cloneThresholdPublic(pub),
		}
		sh, err := he.RestoreThresholdKeyShare(clonedPK, i+1, shareBytes[i])
		if err != nil {
			tb.Fatalf("RestoreThresholdKeyShare(%d): %v", i+1, err)
		}
		shareMap[actor] = sh
	}
	return &ThresholdKeyDistribution{
		PublicKey:   clonedPK,
		Authorities: roster,
		Shares:      shareMap,
	}
}

func sharedThresholdDist2of3(tb testing.TB) (*ThresholdKeyDistribution, []thresholdTestParty) {
	tb.Helper()
	if err := initSharedThresholdFixture(&sharedThresh2of3Fixture, 0, 2, 3); err != nil {
		tb.Fatalf("shared 2-of-3 threshold keygen (default bits): %v", err)
	}
	pubs := make([]Public, len(sharedThresh2of3Fixture.authorities))
	for i, p := range sharedThresh2of3Fixture.authorities {
		pubs[i] = p.pub
	}
	return cloneThresholdDistForPubs(tb, sharedThresh2of3Fixture.pk, sharedThresh2of3Fixture.shareBytes, pubs),
		slices.Clone(sharedThresh2of3Fixture.authorities)
}

func sharedThresholdDist3of5(tb testing.TB) (*ThresholdKeyDistribution, []thresholdTestParty) {
	tb.Helper()
	if err := initSharedThresholdFixture(&sharedThresh3of5Fixture, he.MinThresholdPaillierBits, 3, 5); err != nil {
		tb.Fatalf("shared 3-of-5 threshold keygen (%d): %v", he.MinThresholdPaillierBits, err)
	}
	pubs := make([]Public, len(sharedThresh3of5Fixture.authorities))
	for i, p := range sharedThresh3of5Fixture.authorities {
		pubs[i] = p.pub
	}
	return cloneThresholdDistForPubs(tb, sharedThresh3of5Fixture.pk, sharedThresh3of5Fixture.shareBytes, pubs),
		slices.Clone(sharedThresh3of5Fixture.authorities)
}

func cloneSharedThreshold3of5(tb testing.TB, authPubs []Public) (*ThresholdKeyDistribution, error) {
	tb.Helper()
	if err := initSharedThresholdFixture(&sharedThresh3of5Fixture, he.MinThresholdPaillierBits, 3, 5); err != nil {
		tb.Fatalf("shared 3-of-5 threshold keygen (%d): %v", he.MinThresholdPaillierBits, err)
	}
	if len(authPubs) != 5 {
		return nil, fmt.Errorf("expected 5 authorities, got %d", len(authPubs))
	}
	return cloneThresholdDistForPubs(tb, sharedThresh3of5Fixture.pk, sharedThresh3of5Fixture.shareBytes, authPubs), nil
}

func TestThresholdAccordSubsets2of3And3of5(t *testing.T) {
	t.Parallel()
	if he.DefaultThresholdPaillierBits != 3072 || he.MinThresholdPaillierBits != 3072 {
		t.Fatalf("unexpected threshold constants: Default=%d Min=%d, want 3072/3072",
			he.DefaultThresholdPaillierBits, he.MinThresholdPaillierBits)
	}
	cases := []struct {
		name       string
		threshold  int
		total      int
		ballotMode BallotMode
		getDist    func(testing.TB) (*ThresholdKeyDistribution, []thresholdTestParty)
	}{
		{name: "2-of-3-single-choice-default-3072", threshold: 2, total: 3, ballotMode: BallotSingleChoice, getDist: sharedThresholdDist2of3},
		{name: "3-of-5-approval-3072", threshold: 3, total: 5, ballotMode: BallotApproval, getDist: sharedThresholdDist3of5},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dist, authorities := tc.getDist(t)
			if dist.PublicKey.KeySize() != 3072 || len(dist.PublicKey.NBytes()) != 384 {
				t.Fatalf("unexpected threshold key size: %d bits (%d bytes), want 3072 bits (384 bytes)",
					dist.PublicKey.KeySize(), len(dist.PublicKey.NBytes()))
			}
			// Hand off shares to each authority and ensure distributor retains zero shares.
			authShares := make([]*he.ThresholdKeyShare, tc.total)
			for i, a := range authorities {
				sh, ok := dist.TakeShare(a.pub.ID())
				if !ok || sh == nil {
					t.Fatalf("TakeShare(%d) missing", i+1)
				}
				if err := he.VerifyKeyShare(dist.PublicKey, sh); err != nil {
					t.Fatalf("VerifyKeyShare(%d): %v", i+1, err)
				}
				authShares[i] = sh
			}
			if len(dist.Shares) != 0 {
				t.Fatalf("distributor retained %d shares after TakeShare", len(dist.Shares))
			}

			// 3 voters with distinct weights: 3, 2, 5 (total weight = 10).
			voters := make([]thresholdTestParty, 3)
			weights := []uint64{3, 2, 5}
			voterEntries := make([]ThresholdVoter, 3)
			for i := range voters {
				voters[i] = newThresholdTestParty(t)
				voterEntries[i] = ThresholdVoter{
					Actor:  voters[i].pub.ID(),
					Public: voters[i].pub,
					Weight: weights[i],
				}
			}

			cfg := ThresholdAccordConfig{
				AccordID:    fmt.Sprintf("accord-%s", tc.name),
				BallotMode:  tc.ballotMode,
				Options:     []string{"opt-b", "opt-a"}, // intentionally unsorted to test canonicalization
				Voters:      voterEntries,
				PublicKey:   dist.PublicKey,
				Authorities: dist.Authorities,
			}

			var choices []map[string]BallotPosition
			var wantTallies map[string]ThresholdOptionTally
			if tc.ballotMode == BallotSingleChoice {
				choices = []map[string]BallotPosition{
					{"opt-a": BallotApprove, "opt-b": BallotDissent}, // w=3
					{"opt-a": BallotApprove, "opt-b": BallotAbstain}, // w=2
					{"opt-a": BallotDissent, "opt-b": BallotApprove}, // w=5
				}
				wantTallies = map[string]ThresholdOptionTally{
					"opt-a": {OptionID: "opt-a", ApproveCount: 2, ApproveWeight: 5, DissentCount: 1, DissentWeight: 5},
					"opt-b": {OptionID: "opt-b", ApproveCount: 1, ApproveWeight: 5, DissentCount: 1, DissentWeight: 3},
				}
			} else {
				choices = []map[string]BallotPosition{
					{"opt-a": BallotApprove, "opt-b": BallotApprove}, // w=3
					{"opt-a": BallotApprove, "opt-b": BallotDissent}, // w=2
					{"opt-a": BallotDissent, "opt-b": BallotApprove}, // w=5
				}
				wantTallies = map[string]ThresholdOptionTally{
					"opt-a": {OptionID: "opt-a", ApproveCount: 2, ApproveWeight: 5, DissentCount: 1, DissentWeight: 5},
					"opt-b": {OptionID: "opt-b", ApproveCount: 2, ApproveWeight: 8, DissentCount: 1, DissentWeight: 2},
				}
			}

			ballots := make([]ThresholdSealedBallot, len(voters))
			for i, v := range voters {
				b, err := EncryptThresholdBallot(cfg, v.id, choices[i], Hash(fmt.Sprintf("rationale-%d", i)))
				if err != nil {
					t.Fatalf("EncryptThresholdBallot(%d): %v", i, err)
				}
				// Verify every CDS94 bit proof uses binary NXOR01 wire format.
				for _, ob := range b.Payload.Options {
					if !bytes.HasPrefix(ob.ApproveProof, []byte("NXOR\x01")) ||
						!bytes.HasPrefix(ob.DissentProof, []byte("NXOR\x01")) ||
						!bytes.HasPrefix(ob.ExclusiveProof, []byte("NXOR\x01")) {
						t.Fatalf("voter %d option %s proof missing NXOR01 binary magic", i, ob.OptionID)
					}
				}
				if tc.ballotMode == BallotSingleChoice && !bytes.HasPrefix(b.Payload.SingleChoiceProof, []byte("NXOR\x01")) {
					t.Fatalf("voter %d single_choice proof missing NXOR01 binary magic", i)
				}
				ballots[i] = b
			}

			// Compute the canonical snapshot and all n authority partial decryptions once;
			// then verify that EVERY t-of-n subset reconstructs the exact tally via
			// ThresholdAccordSession + FinalizeThresholdTally + offline VerifyThresholdAccordTally.
			baseSess, err := NewThresholdAccordSession(cfg)
			if err != nil {
				t.Fatalf("NewThresholdAccordSession(base): %v", err)
			}
			for _, b := range ballots {
				if err := baseSess.SubmitBallot(b); err != nil {
					t.Fatalf("SubmitBallot(base): %v", err)
				}
			}
			baseSnap, err := baseSess.CloseVoting()
			if err != nil {
				t.Fatalf("CloseVoting(base): %v", err)
			}
			if baseSnap.ParticipatingCount != 3 || baseSnap.ParticipatingWeight != 10 {
				t.Fatalf("snapshot participation: got (%d, %d), want (3, 10)", baseSnap.ParticipatingCount, baseSnap.ParticipatingWeight)
			}
			allPartials := make([]ThresholdPartialDecryption, tc.total)
			canonCfg := cloneThresholdAccordConfig(cfg)
			if err := runParallelOrdered(tc.total, 0, func(i int) error {
				p, err := ComputeThresholdPartialDecryption(canonCfg, baseSnap, authorities[i].id, authShares[i])
				if err != nil {
					return fmt.Errorf("ComputeThresholdPartialDecryption(auth=%d): %w", i+1, err)
				}
				if err := VerifyThresholdPartialDecryption(canonCfg, baseSnap, p); err != nil {
					return fmt.Errorf("VerifyThresholdPartialDecryption(auth=%d): %w", i+1, err)
				}
				allPartials[i] = p
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			// Verify EVERY t-of-n subset reconstructs the exact tally from Chaum-Pedersen
			// partial decryptions, and exercise full end-to-end ThresholdAccordSession +
			// JSON round-trip + VerifyThresholdAccordTally on representative subsets.
			subsets := thresholdSubsets(tc.total, tc.threshold)
			if err := runParallelOrdered(len(subsets), 0, func(subIdx int) error {
				sub := subsets[subIdx]
				subsetPartials := make([]ThresholdPartialDecryption, 0, len(sub))
				for _, authIdx := range sub {
					subsetPartials = append(subsetPartials, allPartials[authIdx-1])
				}
				combined, err := combineThresholdOptionTallies(canonCfg, baseSnap, subsetPartials)
				if err != nil {
					return fmt.Errorf("combineThresholdOptionTallies(subset=%v): %w", sub, err)
				}
				if len(combined) != 2 {
					return fmt.Errorf("expected 2 option tallies, got %d", len(combined))
				}
				for _, got := range combined {
					want := wantTallies[got.OptionID]
					if got != want {
						return fmt.Errorf("subset %v option %s: got %+v, want %+v", sub, got.OptionID, got, want)
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			{
				sub := subsets[len(subsets)-1]

				sess, err := NewThresholdAccordSession(cfg)
				if err != nil {
					t.Fatalf("NewThresholdAccordSession: %v", err)
				}
				for _, b := range ballots {
					if err := sess.SubmitBallot(b); err != nil {
						t.Fatalf("SubmitBallot: %v", err)
					}
				}
				snap, err := sess.CloseVoting()
				if err != nil {
					t.Fatalf("CloseVoting: %v", err)
				}
				if snap.AggregateDigest != baseSnap.AggregateDigest {
					t.Fatalf("non-deterministic aggregate digest across sessions")
				}

				for _, authIdx := range sub {
					if err := sess.SubmitThresholdPartialDecryption(allPartials[authIdx-1]); err != nil {
						t.Fatalf("SubmitThresholdPartialDecryption(auth=%d): %v", authIdx, err)
					}
				}

				tally, err := sess.FinalizeThresholdTally()
				if err != nil {
					t.Fatalf("FinalizeThresholdTally(subset=%v): %v", sub, err)
				}
				if tally.ParticipatingCount != 3 || tally.ParticipatingWeight != 10 {
					t.Fatalf("tally participation: got (%d, %d), want (3, 10)", tally.ParticipatingCount, tally.ParticipatingWeight)
				}
				if len(tally.Tallies) != 2 {
					t.Fatalf("expected 2 option tallies, got %d", len(tally.Tallies))
				}
				for _, got := range tally.Tallies {
					want := wantTallies[got.OptionID]
					if got != want {
						t.Fatalf("subset %v option %s: got %+v, want %+v", sub, got.OptionID, got, want)
					}
				}

				// Pure offline verification after JSON wire round-trip (zero private keys).
				raw, err := json.Marshal(tally)
				if err != nil {
					t.Fatalf("json.Marshal(tally): %v", err)
				}
				var wireTally ThresholdAccordTally
				if err := json.Unmarshal(raw, &wireTally); err != nil {
					t.Fatalf("json.Unmarshal(tally): %v", err)
				}
				if err := VerifyThresholdAccordTally(wireTally); err != nil {
					t.Fatalf("VerifyThresholdAccordTally(subset=%v): %v", sub, err)
				}
			}
		})
	}
}

func TestThresholdAccordAdversarial(t *testing.T) {
	t.Parallel()
	// 3-of-5 threshold committee (3072-bit).
	dist, authorities := sharedThresholdDist3of5(t)
	authPubs := make([]Public, 5)
	for i, a := range authorities {
		authPubs[i] = a.pub
	}
	for _, badBits := range []int{-1, 256, 512, 1024, 2048, 3070, 3071, 3073, 8194} {
		if _, err := NewThresholdKeyDistribution(badBits, 2, authPubs[:3]); !errors.Is(err, he.ErrThresholdParams) {
			t.Fatalf("NewThresholdKeyDistribution(%d) = %v, want he.ErrThresholdParams", badBits, err)
		}
	}
	authShares := make([]*he.ThresholdKeyShare, 5)
	for i, a := range authorities {
		sh, _ := dist.TakeShare(a.pub.ID())
		authShares[i] = sh
	}

	voter1 := newThresholdTestParty(t)
	voter2 := newThresholdTestParty(t)
	outsider := newThresholdTestParty(t)

	cfg := ThresholdAccordConfig{
		AccordID:   "accord-adversarial-v3",
		BallotMode: BallotApproval,
		Options:    []string{"opt-alpha"},
		Voters: []ThresholdVoter{
			{Actor: voter1.pub.ID(), Public: voter1.pub, Weight: 2},
			{Actor: voter2.pub.ID(), Public: voter2.pub, Weight: 3},
		},
		PublicKey:   dist.PublicKey,
		Authorities: dist.Authorities,
	}

	for _, smallBits := range []int{512, 1024, 2048, 3071} {
		weakPK := dist.PublicKey.Clone()
		weakPK.N = testNexRSAModulusOfBits(t, smallBits).Bytes()
		weakCfg := cfg
		weakCfg.PublicKey = weakPK
		if err := weakCfg.Validate(); !errors.Is(err, ErrAccordSpec) {
			t.Fatalf("ThresholdAccordConfig.Validate accepted %d-bit modulus: %v", smallBits, err)
		}
		if _, err := NewThresholdAccordSession(weakCfg); !errors.Is(err, ErrAccordSpec) {
			t.Fatalf("NewThresholdAccordSession accepted %d-bit modulus: %v", smallBits, err)
		}
	}

	sess, err := NewThresholdAccordSession(cfg)
	if err != nil {
		t.Fatalf("NewThresholdAccordSession: %v", err)
	}

	b1, err := EncryptThresholdBallot(cfg, voter1.id, map[string]BallotPosition{
		"opt-alpha": BallotApprove,
	}, Hash("v1"))
	if err != nil {
		t.Fatalf("EncryptThresholdBallot(v1): %v", err)
	}
	b2, err := EncryptThresholdBallot(cfg, voter2.id, map[string]BallotPosition{
		"opt-alpha": BallotDissent,
	}, Hash("v2"))
	if err != nil {
		t.Fatalf("EncryptThresholdBallot(v2): %v", err)
	}

	// 1. Tampered voter CDS94 proof (even when re-signed by the legitimate voter!) must fail closed.
	badProofBallot := cloneThresholdSealedBallot(b1)
	badProofBallot.Payload.Options[0].ApproveProof[len(badProofBallot.Payload.Options[0].ApproveProof)-1] ^= 0x01
	badProofBallot = resignThresholdBallot(t, badProofBallot, voter1.id)
	if err := sess.SubmitBallot(badProofBallot); !errors.Is(err, ErrThresholdBallotProof) || !errors.Is(err, he.ErrBitProof) {
		t.Fatalf("tampered voter CDS94 proof: got %v, want ErrThresholdBallotProof/ErrBitProof", err)
	}

	// 2. Legacy JSON CDS94 proof (non-NXOR01) must fail closed even if mathematically valid and signed.
	pub, err := cfg.PublicKey.Paillier()
	if err != nil {
		t.Fatalf("cfg.PublicKey.Paillier: %v", err)
	}
	ct1, r1, err := pub.EncryptBitWithR(1)
	if err != nil {
		t.Fatalf("EncryptBitWithR: %v", err)
	}
	jsonProof, err := pub.ProveBitJSON(
		new(big.Int).SetBytes(ct1), r1, 1,
		thresholdBallotProofDomain(cfg.AccordID, voter1.pub.ID(), "opt-alpha", sealedSlotApprove),
	)
	if err != nil {
		t.Fatalf("ProveBitJSON: %v", err)
	}
	legacyBallot := cloneThresholdSealedBallot(b1)
	legacyBallot.Payload.Options[0].ApproveCT = ct1
	legacyBallot.Payload.Options[0].ApproveProof = jsonProof
	legacyBallot = resignThresholdBallot(t, legacyBallot, voter1.id)
	if err := sess.SubmitBallot(legacyBallot); !errors.Is(err, ErrThresholdBallotProof) {
		t.Fatalf("legacy non-NXOR01 JSON proof: got %v, want ErrThresholdBallotProof", err)
	}

	// 3. Forged voter ballot encrypting 2 (invalid bit) re-signed by legitimate voter must fail closed.
	ctTwo, err := pub.Encrypt(big.NewInt(2))
	if err != nil {
		t.Fatalf("Encrypt(2): %v", err)
	}
	badValBallot := cloneThresholdSealedBallot(b1)
	badValBallot.Payload.Options[0].ApproveCT = ctTwo
	badValBallot = resignThresholdBallot(t, badValBallot, voter1.id)
	if err := sess.SubmitBallot(badValBallot); !errors.Is(err, ErrThresholdBallotProof) {
		t.Fatalf("forged value=2 ballot: got %v, want ErrThresholdBallotProof", err)
	}

	// 4. Unadmitted outsider ballot / wrong signature rejected.
	badSigBallot := cloneThresholdSealedBallot(b1)
	badSigBallot.Signature[0] ^= 0xff
	if err := sess.SubmitBallot(badSigBallot); !errors.Is(err, ErrAccordAuthority) {
		t.Fatalf("tampered voter signature: got %v, want ErrAccordAuthority", err)
	}
	if _, err := EncryptThresholdBallot(cfg, outsider.id, map[string]BallotPosition{"opt-alpha": BallotApprove}, Hash("out")); !errors.Is(err, ErrAccordAuthority) {
		t.Fatalf("outsider EncryptThresholdBallot: got %v, want ErrAccordAuthority", err)
	}

	// Submit legitimate ballots and reject duplicate vote.
	if err := sess.SubmitBallot(b1); err != nil {
		t.Fatalf("SubmitBallot(b1): %v", err)
	}
	if err := sess.SubmitBallot(b1); !errors.Is(err, ErrAccordEquivocation) {
		t.Fatalf("duplicate ballot: got %v, want ErrAccordEquivocation", err)
	}
	if err := sess.SubmitBallot(b2); err != nil {
		t.Fatalf("SubmitBallot(b2): %v", err)
	}

	// Premature FinalizeThresholdTally before voting closes fails closed.
	if _, err := sess.FinalizeThresholdTally(); !errors.Is(err, ErrAccordPhase) {
		t.Fatalf("FinalizeThresholdTally during voting: got %v, want ErrAccordPhase", err)
	}

	snap, err := sess.CloseVoting()
	if err != nil {
		t.Fatalf("CloseVoting: %v", err)
	}

	// Late ballot after CloseVoting fails closed.
	if err := sess.SubmitBallot(b1); !errors.Is(err, ErrAccordPhase) {
		t.Fatalf("late ballot after CloseVoting: got %v, want ErrAccordPhase", err)
	}

	// Generate valid partial decryptions for all 5 authorities.
	partials := make([]ThresholdPartialDecryption, 5)
	for i := 0; i < 5; i++ {
		p, err := ComputeThresholdPartialDecryption(cfg, snap, authorities[i].id, authShares[i])
		if err != nil {
			t.Fatalf("ComputeThresholdPartialDecryption(%d): %v", i+1, err)
		}
		partials[i] = p
	}

	// 5. Corrupted c_i re-signed by the REAL Byzantine authority must be rejected by Chaum-Pedersen ZK proof!
	corruptShare := cloneThresholdPartialDecryption(partials[0])
	ci := corruptShare.Options[0].ApproveCountShare.PartialCiphertext
	ci[len(ci)-1] ^= 0x01
	corruptShare = resignThresholdPartial(t, corruptShare, authorities[0].id)
	if err := sess.SubmitThresholdPartialDecryption(corruptShare); !errors.Is(err, ErrThresholdPartialProof) || !errors.Is(err, he.ErrThresholdProof) {
		t.Fatalf("Byzantine re-signed corrupted c_i: got %v, want ErrThresholdPartialProof/ErrThresholdProof", err)
	}

	// 6. Corrupted Ed25519 signature rejected.
	badSigPartial := cloneThresholdPartialDecryption(partials[0])
	badSigPartial.Signature[0] ^= 0x80
	if err := sess.SubmitThresholdPartialDecryption(badSigPartial); !errors.Is(err, ErrAccordAuthority) {
		t.Fatalf("bad authority Ed25519 signature: got %v, want ErrAccordAuthority", err)
	}

	// 7. Swapped authority index (even when re-signed by target authority!) rejected by Chaum-Pedersen ZK proof.
	swappedIdx := cloneThresholdPartialDecryption(partials[0])
	swappedIdx.AuthorityIndex = 2
	swappedIdx.AuthorityActor = authorities[1].pub.ID()
	for i := range swappedIdx.Options {
		swappedIdx.Options[i].ApproveCountShare.Index = 2
		swappedIdx.Options[i].ApproveWeightShare.Index = 2
		swappedIdx.Options[i].DissentCountShare.Index = 2
		swappedIdx.Options[i].DissentWeightShare.Index = 2
	}
	swappedIdx = resignThresholdPartial(t, swappedIdx, authorities[1].id)
	if err := sess.SubmitThresholdPartialDecryption(swappedIdx); !errors.Is(err, ErrThresholdPartialProof) {
		t.Fatalf("swapped authority index (re-signed): got %v, want ErrThresholdPartialProof", err)
	}

	// 8. Wrong AccordID / wrong AggregateDigest rejected (both raw and re-signed with wrong context).
	wrongAccordCfg := cloneThresholdAccordConfig(cfg)
	wrongAccordCfg.AccordID = "accord-foreign-other"
	wrongSnap := cloneThresholdTallySnapshot(snap)
	wrongSnap.AccordID = wrongAccordCfg.AccordID
	foreignPartial, err := ComputeThresholdPartialDecryption(wrongAccordCfg, wrongSnap, authorities[0].id, authShares[0])
	if err != nil {
		t.Fatalf("ComputeThresholdPartialDecryption(foreign): %v", err)
	}
	if err := sess.SubmitThresholdPartialDecryption(foreignPartial); !errors.Is(err, ErrAccordStale) {
		t.Fatalf("foreign AccordID partial: got %v, want ErrAccordStale", err)
	}
	// Now rewrite AccordID to match target session and re-sign with real authority key:
	// Chaum-Pedersen ZK proof MUST STILL REJECT because contextDigest bound the foreign AccordID!
	reboundPartial := cloneThresholdPartialDecryption(foreignPartial)
	reboundPartial.AccordID = cfg.AccordID
	reboundPartial = resignThresholdPartial(t, reboundPartial, authorities[0].id)
	if err := sess.SubmitThresholdPartialDecryption(reboundPartial); !errors.Is(err, ErrThresholdPartialProof) {
		t.Fatalf("rebound foreign AccordID partial (re-signed): got %v, want ErrThresholdPartialProof", err)
	}

	// 9. Submit < t (2 of 3 required) shares -> FinalizeThresholdTally MUST fail closed with ErrThresholdQuorum!
	if err := sess.SubmitPartialDecryption(partials[0]); err != nil {
		t.Fatalf("SubmitPartialDecryption(1): %v", err)
	}
	// Duplicate authority index rejected!
	if err := sess.SubmitThresholdPartialDecryption(partials[0]); !errors.Is(err, ErrThresholdDuplicateShare) || !errors.Is(err, he.ErrDuplicateShareIndex) {
		t.Fatalf("duplicate authority share: got %v, want ErrThresholdDuplicateShare/ErrDuplicateShareIndex", err)
	}
	if err := sess.SubmitThresholdPartialDecryption(partials[2]); err != nil {
		t.Fatalf("SubmitThresholdPartialDecryption(3): %v", err)
	}
	if _, err := sess.FinalizeThresholdTally(); !errors.Is(err, ErrThresholdQuorum) || !errors.Is(err, he.ErrInsufficientShares) {
		t.Fatalf("2-of-3 shares FinalizeThresholdTally: got %v, want ErrThresholdQuorum/ErrInsufficientShares", err)
	}

	// Submit 3rd valid share (index 5) -> FinalizeThresholdTally succeeds!
	if err := sess.SubmitThresholdPartialDecryption(partials[4]); err != nil {
		t.Fatalf("SubmitThresholdPartialDecryption(5): %v", err)
	}
	tally, err := sess.FinalizeThresholdTally()
	if err != nil {
		t.Fatalf("FinalizeThresholdTally(3-of-5): %v", err)
	}
	if err := VerifyThresholdAccordTally(*tally); err != nil {
		t.Fatalf("VerifyThresholdAccordTally(valid): %v", err)
	}

	// 10. Offline VerifyThresholdAccordTally adversarial tampering checks:
	// 10a. Fewer than t shares in offline bundle -> ErrThresholdQuorum.
	underQuorum := cloneThresholdAccordTally(tally)
	underQuorum.PartialDecryptions = underQuorum.PartialDecryptions[:2]
	if err := VerifyThresholdAccordTally(*underQuorum); !errors.Is(err, ErrThresholdQuorum) {
		t.Fatalf("offline <t shares: got %v, want ErrThresholdQuorum", err)
	}

	// 10b. Duplicate authority share in offline bundle -> ErrThresholdDuplicateShare.
	dupOffline := cloneThresholdAccordTally(tally)
	dupOffline.PartialDecryptions[2] = cloneThresholdPartialDecryption(dupOffline.PartialDecryptions[0])
	if err := VerifyThresholdAccordTally(*dupOffline); !errors.Is(err, ErrThresholdDuplicateShare) {
		t.Fatalf("offline duplicate share: got %v, want ErrThresholdDuplicateShare", err)
	}

	// 10c. Tampered plaintext tally count (even with recomputed TallyDigest!) -> ErrAccordEvidence.
	forgedCount := cloneThresholdAccordTally(tally)
	forgedCount.Tallies[0].ApproveCount++
	forgedCount.TallyDigest, _ = computeThresholdTallyDigest(*forgedCount)
	if err := VerifyThresholdAccordTally(*forgedCount); !errors.Is(err, ErrAccordEvidence) {
		t.Fatalf("offline forged tally count: got %v, want ErrAccordEvidence", err)
	}

	// 10d. Tampered voter ballot NXOR01 proof inside offline bundle (re-signed by voter) -> ErrThresholdBallotProof.
	tamperedBallotTally := cloneThresholdAccordTally(tally)
	tamperedBallotTally.Ballots[0].Payload.Options[0].ApproveProof[10] ^= 0x01
	var b0Voter Identity
	if tamperedBallotTally.Ballots[0].Actor == voter1.pub.ID() {
		b0Voter = voter1.id
	} else {
		b0Voter = voter2.id
	}
	tamperedBallotTally.Ballots[0] = resignThresholdBallot(t, tamperedBallotTally.Ballots[0], b0Voter)
	if err := VerifyThresholdAccordTally(*tamperedBallotTally); !errors.Is(err, ErrThresholdBallotProof) {
		t.Fatalf("offline tampered voter proof: got %v, want ErrThresholdBallotProof", err)
	}

	// 10e. Tampered partial share in offline bundle (re-signed by authority) -> ErrThresholdPartialProof.
	tamperedPartialTally := cloneThresholdAccordTally(tally)
	p0 := &tamperedPartialTally.PartialDecryptions[0]
	p0.Options[0].ApproveCountShare.PartialCiphertext[len(p0.Options[0].ApproveCountShare.PartialCiphertext)-1] ^= 0x01
	tamperedPartialTally.PartialDecryptions[0] = resignThresholdPartial(t, *p0, authorities[p0.AuthorityIndex-1].id)
	if err := VerifyThresholdAccordTally(*tamperedPartialTally); !errors.Is(err, ErrThresholdPartialProof) {
		t.Fatalf("offline tampered partial share: got %v, want ErrThresholdPartialProof", err)
	}
}

func TestThresholdAccordConcurrentBallotsAndSharesRace(t *testing.T) {
	t.Parallel()
	dist, authorities := sharedThresholdDist3of5(t)
	authShares := make([]*he.ThresholdKeyShare, 5)
	for i, a := range authorities {
		sh, _ := dist.TakeShare(a.pub.ID())
		authShares[i] = sh
	}

	const numVoters = 3
	voters := make([]thresholdTestParty, numVoters)
	voterEntries := make([]ThresholdVoter, numVoters)
	for i := 0; i < numVoters; i++ {
		voters[i] = newThresholdTestParty(t)
		voterEntries[i] = ThresholdVoter{
			Actor:  voters[i].pub.ID(),
			Public: voters[i].pub,
			Weight: uint64(i + 1), // weights 1..3, total = 6
		}
	}

	cfg := ThresholdAccordConfig{
		AccordID:    "accord-concurrent-race",
		BallotMode:  BallotApproval,
		Options:     []string{"opt-1"},
		Voters:      voterEntries,
		PublicKey:   dist.PublicKey,
		Authorities: dist.Authorities,
	}

	// Pre-encrypt ballots concurrently (voters 0,2 approve opt-1; voter 1 dissents opt-1).
	ballots := make([]ThresholdSealedBallot, numVoters)
	var encWG sync.WaitGroup
	encErrs := make(chan error, numVoters)
	for i := 0; i < numVoters; i++ {
		encWG.Add(1)
		go func(idx int) {
			defer encWG.Done()
			ch := map[string]BallotPosition{"opt-1": BallotApprove}
			if idx%2 == 1 {
				ch = map[string]BallotPosition{"opt-1": BallotDissent}
			}
			b, err := EncryptThresholdBallot(cfg, voters[idx].id, ch, Hash(fmt.Sprintf("race-v-%d", idx)))
			if err != nil {
				encErrs <- err
				return
			}
			ballots[idx] = b
		}(i)
	}
	encWG.Wait()
	close(encErrs)
	for err := range encErrs {
		t.Fatalf("concurrent EncryptThresholdBallot: %v", err)
	}

	sess, err := NewThresholdAccordSession(cfg)
	if err != nil {
		t.Fatalf("NewThresholdAccordSession: %v", err)
	}

	// Phase 1 concurrency: race each voter's ballot twice + premature partial submission attempts.
	var voteWG sync.WaitGroup
	var acceptedBallots atomic.Int32
	for i := 0; i < numVoters; i++ {
		for dup := 0; dup < 2; dup++ {
			voteWG.Add(1)
			go func(b ThresholdSealedBallot) {
				defer voteWG.Done()
				err := sess.SubmitBallot(b)
				if err == nil {
					acceptedBallots.Add(1)
				} else if !errors.Is(err, ErrAccordEquivocation) {
					t.Errorf("unexpected SubmitBallot error: %v", err)
				}
			}(ballots[i])
		}
	}
	// Concurrent readers + premature Finalize attempts during voting.
	for r := 0; r < 4; r++ {
		voteWG.Add(1)
		go func() {
			defer voteWG.Done()
			_ = sess.Phase()
			_ = sess.BallotCount()
			if _, err := sess.FinalizeThresholdTally(); !errors.Is(err, ErrAccordPhase) {
				t.Errorf("premature finalize during voting: got %v, want ErrAccordPhase", err)
			}
		}()
	}
	voteWG.Wait()
	if got := int(acceptedBallots.Load()); got != numVoters {
		t.Fatalf("accepted ballots: got %d, want %d", got, numVoters)
	}

	// Concurrent idempotent CloseVoting calls.
	snaps := make([]ThresholdTallySnapshot, 4)
	var closeWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		closeWG.Add(1)
		go func(idx int) {
			defer closeWG.Done()
			sn, err := sess.CloseVoting()
			if err != nil {
				t.Errorf("CloseVoting(%d): %v", idx, err)
				return
			}
			snaps[idx] = sn
		}(g)
	}
	closeWG.Wait()
	snap := snaps[0]
	for i := 1; i < len(snaps); i++ {
		if snaps[i].AggregateDigest != snap.AggregateDigest {
			t.Fatalf("concurrent CloseVoting produced divergent digests")
		}
	}

	// Phase 2 concurrency: race all 5 authorities' partial decryptions (with duplicates)
	// alongside late ballot rejections and concurrent FinalizeThresholdTally attempts.
	var tallyWG sync.WaitGroup
	var acceptedPartials atomic.Int32
	for i := 0; i < 5; i++ {
		p, err := ComputeThresholdPartialDecryption(cfg, snap, authorities[i].id, authShares[i])
		if err != nil {
			t.Fatalf("ComputeThresholdPartialDecryption(%d): %v", i+1, err)
		}
		for dup := 0; dup < 2; dup++ {
			tallyWG.Add(1)
			go func(pd ThresholdPartialDecryption) {
				defer tallyWG.Done()
				err := sess.SubmitThresholdPartialDecryption(pd)
				if err == nil {
					acceptedPartials.Add(1)
				} else if !errors.Is(err, ErrThresholdDuplicateShare) && !errors.Is(err, ErrAccordPhase) {
					t.Errorf("unexpected SubmitThresholdPartialDecryption error: %v", err)
				}
			}(p)
		}
	}
	// Late ballots racing with share submissions must cleanly fail with ErrAccordPhase.
	for i := 0; i < 3; i++ {
		tallyWG.Add(1)
		go func(b ThresholdSealedBallot) {
			defer tallyWG.Done()
			if err := sess.SubmitBallot(b); !errors.Is(err, ErrAccordPhase) {
				t.Errorf("late ballot during tallying: got %v, want ErrAccordPhase", err)
			}
		}(ballots[i])
	}
	tallyWG.Wait()
	if got := int(acceptedPartials.Load()); got != 5 {
		t.Fatalf("accepted partial decryptions: got %d, want 5", got)
	}

	// Concurrent FinalizeThresholdTally calls must all return identical verified tallies.
	results := make([]*ThresholdAccordTally, 4)
	var finWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		finWG.Add(1)
		go func(idx int) {
			defer finWG.Done()
			res, err := sess.FinalizeThresholdTally()
			if err != nil {
				t.Errorf("FinalizeThresholdTally(%d): %v", idx, err)
				return
			}
			results[idx] = res
		}(g)
	}
	finWG.Wait()

	finalTally := results[0]
	if finalTally == nil {
		t.Fatalf("expected non-nil finalized tally")
	}
	for i := 1; i < len(results); i++ {
		if results[i] == nil || results[i].TallyDigest != finalTally.TallyDigest {
			t.Fatalf("concurrent FinalizeThresholdTally produced divergent digests")
		}
	}
	if err := VerifyThresholdAccordTally(*finalTally); err != nil {
		t.Fatalf("VerifyThresholdAccordTally: %v", err)
	}
	// Voters 0(w=1), 2(w=3) approved opt-1 (count=2, weight=4) and voter 1(w=2) dissented opt-1.
	wantOpt1 := ThresholdOptionTally{OptionID: "opt-1", ApproveCount: 2, ApproveWeight: 4, DissentCount: 1, DissentWeight: 2}
	if len(finalTally.Tallies) != 1 || finalTally.Tallies[0] != wantOpt1 {
		t.Fatalf("unexpected tallies: got %+v, want [%+v]", finalTally.Tallies, wantOpt1)
	}
}

func TestThresholdAccordEmptyBallots(t *testing.T) {
	t.Parallel()
	// Zero voter ballots: all aggregate ciphertexts are []byte{1}, threshold decryption yields 0.
	dist, authorities := sharedThresholdDist2of3(t)
	voter := newThresholdTestParty(t)
	cfg := ThresholdAccordConfig{
		AccordID:    "accord-empty-0-ballots",
		BallotMode:  BallotApproval,
		Options:     []string{"opt-only"},
		Voters:      []ThresholdVoter{{Actor: voter.pub.ID(), Public: voter.pub, Weight: 1}},
		PublicKey:   dist.PublicKey,
		Authorities: dist.Authorities,
	}
	sess, err := NewThresholdAccordSession(cfg)
	if err != nil {
		t.Fatalf("NewThresholdAccordSession: %v", err)
	}
	snap, err := sess.CloseVoting()
	if err != nil {
		t.Fatalf("CloseVoting: %v", err)
	}
	for i := 0; i < 2; i++ {
		sh, _ := dist.TakeShare(authorities[i].pub.ID())
		p, err := ComputeThresholdPartialDecryption(cfg, snap, authorities[i].id, sh)
		if err != nil {
			t.Fatalf("ComputeThresholdPartialDecryption(%d): %v", i+1, err)
		}
		if err := sess.SubmitThresholdPartialDecryption(p); err != nil {
			t.Fatalf("SubmitThresholdPartialDecryption(%d): %v", i+1, err)
		}
	}
	tally, err := sess.FinalizeThresholdTally()
	if err != nil {
		t.Fatalf("FinalizeThresholdTally: %v", err)
	}
	if err := VerifyThresholdAccordTally(*tally); err != nil {
		t.Fatalf("VerifyThresholdAccordTally(0 ballots): %v", err)
	}
	want := ThresholdOptionTally{OptionID: "opt-only", ApproveCount: 0, ApproveWeight: 0, DissentCount: 0, DissentWeight: 0}
	if len(tally.Tallies) != 1 || tally.Tallies[0] != want {
		t.Fatalf("0-ballot tally: got %+v, want %+v", tally.Tallies, want)
	}
	dist.WipeShares()
}
