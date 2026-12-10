package nex

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

var (
	sharedHePaillierOnce sync.Once
	sharedHePaillierKey  *he.Paillier
	sharedHePaillierErr  error

	sharedSealedKeyAltOnce sync.Once
	sharedSealedKeyAlt     *SealedTallyKey
	sharedSealedKeyAltErr  error
)

func sharedTestHePaillier3072(tb testing.TB) *he.Paillier {
	tb.Helper()
	sharedHePaillierOnce.Do(func() {
		sharedHePaillierKey, sharedHePaillierErr = he.NewPaillier(he.DefaultPaillierBits)
	})
	if sharedHePaillierErr != nil {
		tb.Fatalf("he.NewPaillier(%d): %v", he.DefaultPaillierBits, sharedHePaillierErr)
	}
	return sharedHePaillierKey
}

func sharedTestSealedTallyKey(tb testing.TB) *SealedTallyKey {
	tb.Helper()
	return &SealedTallyKey{p: sharedTestHePaillier3072(tb)}
}

func sharedTestSealedTallyKeyAlt(tb testing.TB) *SealedTallyKey {
	tb.Helper()
	sharedSealedKeyAltOnce.Do(func() {
		sharedSealedKeyAlt, sharedSealedKeyAltErr = NewSealedTallyKey(he.DefaultPaillierBits)
	})
	if sharedSealedKeyAltErr != nil {
		tb.Fatalf("NewSealedTallyKey(%d) alt: %v", he.DefaultPaillierBits, sharedSealedKeyAltErr)
	}
	return sharedSealedKeyAlt
}

var (
	testNexRSAModulusCacheMu sync.Mutex
	testNexRSAModulusCache   = make(map[int]*big.Int)
)

func testNexRSAModulusOfBits(tb testing.TB, bits int) *big.Int {
	tb.Helper()
	testNexRSAModulusCacheMu.Lock()
	if cached, ok := testNexRSAModulusCache[bits]; ok {
		out := new(big.Int).Set(cached)
		testNexRSAModulusCacheMu.Unlock()
		return out
	}
	testNexRSAModulusCacheMu.Unlock()

	pBits := bits / 2
	qBits := bits - pBits
	for {
		p, err := rand.Prime(rand.Reader, pBits)
		if err != nil {
			tb.Fatal(err)
		}
		q, err := rand.Prime(rand.Reader, qBits)
		if err != nil {
			tb.Fatal(err)
		}
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() == bits {
			testNexRSAModulusCacheMu.Lock()
			testNexRSAModulusCache[bits] = new(big.Int).Set(n)
			testNexRSAModulusCacheMu.Unlock()
			return n
		}
	}
}

type sealedAccordFixture struct {
	fx       accordFixture
	tallyKey *SealedTallyKey
	tally    accordActor
}

func newSealedAccordFixture(t *testing.T, sharedKey *SealedTallyKey) sealedAccordFixture {
	t.Helper()
	fx := newAccordFixture(t)
	tally := newAccordActor(t)
	if sharedKey == nil {
		sharedKey = sharedTestSealedTallyKey(t)
	}
	fx.spec.Participants = append(fx.spec.Participants, tally.pub)
	// Make release/security vote-only unless needed, and give dedicated tally authority resolve permission.
	fx.spec.Roles = []AccordRoleGrant{
		{
			ID: "release-vote", Actor: fx.release.pub.ID(), Scope: fx.spec.Scope,
			DomainRoles: []string{"release"}, Permissions: []AccordPermission{AccordPermitVote},
			Weight: 2, ExpiresAtHeight: 15, LimitsHash: Hash("release-limits"),
		},
		{
			ID: "sre-vote", Actor: fx.sre.pub.ID(), Scope: fx.spec.Scope,
			DomainRoles: []string{"sre"}, Permissions: []AccordPermission{AccordPermitVote},
			Weight: 2, ExpiresAtHeight: 15, LimitsHash: Hash("sre-limits"),
		},
		{
			ID: "safety-vote", Actor: fx.safety.pub.ID(), Scope: fx.spec.Scope,
			DomainRoles: []string{"safety"}, Permissions: []AccordPermission{AccordPermitVote, AccordPermitVeto},
			Weight: 2, ExpiresAtHeight: 15, LimitsHash: Hash("safety-limits"),
		},
		{
			ID: "security-vote", Actor: fx.security.pub.ID(), Scope: fx.spec.Scope,
			DomainRoles: []string{"security"}, Permissions: []AccordPermission{AccordPermitVote},
			Weight: 1, ExpiresAtHeight: 15, LimitsHash: Hash("security-limits"),
		},
		{
			ID: "tally-resolve", Actor: tally.pub.ID(), Scope: fx.spec.Scope,
			Permissions: []AccordPermission{AccordPermitResolve}, ExpiresAtHeight: 20, LimitsHash: Hash("tally-limits"),
		},
	}
	fx.spec.Rules.BallotPrivacy = BallotPrivacySealedPaillier
	fx.spec.Rules.RequireIndependentResolver = true
	fx.spec.SealedTally = &SealedTallyConfig{
		PublicKey:      sharedKey.PublicKey(),
		TallyAuthority: tally.pub.ID(),
	}
	return sealedAccordFixture{fx: fx, tallyKey: sharedKey, tally: tally}
}

func castSealedVoteWithVetoes(
	t *testing.T,
	a *Accord,
	actor accordActor,
	grant string,
	height uint64,
	reqID string,
	choices map[string]BallotPosition,
	vetoedOptions []string,
	rationale string,
) string {
	t.Helper()
	b := a.Bundle()
	sealed, err := EncryptSealedBallotWithVetoes(b.Spec, a.View().ID, actor.pub.ID(), choices, vetoedOptions, Hash(rationale))
	if err != nil {
		t.Fatalf("EncryptSealedBallotWithVetoes(%s): %v", reqID, err)
	}
	return accordMustApply(t, a, actor, grant, "vote", reqID, height, func(c *AccordCommand) {
		c.Vote = &VotePayload{Sealed: sealed}
	})
}

func castSealedVote(
	t *testing.T,
	a *Accord,
	actor accordActor,
	grant string,
	height uint64,
	reqID string,
	choices map[string]BallotPosition,
	rationale string,
) string {
	t.Helper()
	return castSealedVoteWithVetoes(t, a, actor, grant, height, reqID, choices, nil, rationale)
}

func resolveSealedAccord(t *testing.T, a *Accord, tallyKey *SealedTallyKey, tallyActor accordActor, grant string, height uint64, reqID string) string {
	t.Helper()
	proof, err := tallyKey.TallyAccord(a.Bundle())
	if err != nil {
		t.Fatalf("TallyAccord: %v", err)
	}
	return accordMustApply(t, a, tallyActor, grant, "resolve", reqID, height, func(c *AccordCommand) {
		c.Resolve = &ResolvePayload{ReasonHash: Hash("sealed-tally"), SealedTally: proof}
	})
}

func TestV202AccordSpecIDStability(t *testing.T) {
	fx := newAccordFixture(t)
	// Confirm defaults are "" and nil.
	if fx.spec.Rules.BallotPrivacy != "" || fx.spec.SealedTally != nil {
		t.Fatalf("unexpected non-zero defaults: privacy=%q tally=%v", fx.spec.Rules.BallotPrivacy, fx.spec.SealedTally)
	}
	raw, err := json.Marshal(struct {
		Domain string     `json:"domain"`
		Spec   AccordSpec `json:"spec"`
	}{AccordSpecHashDomain, fx.spec})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"ballot_privacy"`)) || bytes.Contains(raw, []byte(`"sealed_tally"`)) {
		t.Fatalf("v2.0.2 AccordSpec JSON unexpectedly serialized sealed fields: %s", raw)
	}

	// Verify exact parity with a legacy struct lacking BallotPrivacy and SealedTally.
	type legacyRules struct {
		BallotMode                 BallotMode        `json:"ballot_mode"`
		MinParticipationCount      uint64            `json:"min_participation_count,omitempty"`
		MinParticipationWeight     uint64            `json:"min_participation_weight,omitempty"`
		MinApprovalCount           uint64            `json:"min_approval_count"`
		MinApprovalWeight          uint64            `json:"min_approval_weight"`
		MinApprovalMarginWeight    uint64            `json:"min_approval_margin_weight,omitempty"`
		MandatoryRoles             []RoleRequirement `json:"mandatory_roles,omitempty"`
		Veto                       VetoPolicy        `json:"veto"`
		TieBreak                   TieBreakPolicy    `json:"tie_break"`
		RequireIndependentResolver bool              `json:"require_independent_resolver,omitempty"`
	}
	type legacySpec struct {
		Version          int               `json:"version"`
		Nonce            string            `json:"nonce"`
		Purpose          string            `json:"purpose"`
		Scope            string            `json:"scope"`
		PolicyHash       string            `json:"policy_hash"`
		Participants     []Public          `json:"participants"`
		Roles            []AccordRoleGrant `json:"roles"`
		Evidence         []EvidenceSlot    `json:"evidence,omitempty"`
		Options          []AccordOption    `json:"options,omitempty"`
		AllowProposals   bool              `json:"allow_proposals,omitempty"`
		ProposalByHeight uint64            `json:"proposal_by_height,omitempty"`
		VoteByHeight     uint64            `json:"vote_by_height"`
		ResolveByHeight  uint64            `json:"resolve_by_height"`
		Rules            legacyRules       `json:"rules"`
		MaxEvents        uint32            `json:"max_events"`
	}
	legacy := legacySpec{
		Version: fx.spec.Version, Nonce: fx.spec.Nonce, Purpose: fx.spec.Purpose, Scope: fx.spec.Scope,
		PolicyHash: fx.spec.PolicyHash, Participants: fx.spec.Participants, Roles: fx.spec.Roles,
		Evidence: fx.spec.Evidence, Options: fx.spec.Options, AllowProposals: fx.spec.AllowProposals,
		ProposalByHeight: fx.spec.ProposalByHeight, VoteByHeight: fx.spec.VoteByHeight,
		ResolveByHeight: fx.spec.ResolveByHeight, MaxEvents: fx.spec.MaxEvents,
		Rules: legacyRules{
			BallotMode: fx.spec.Rules.BallotMode, MinParticipationCount: fx.spec.Rules.MinParticipationCount,
			MinParticipationWeight: fx.spec.Rules.MinParticipationWeight, MinApprovalCount: fx.spec.Rules.MinApprovalCount,
			MinApprovalWeight: fx.spec.Rules.MinApprovalWeight, MinApprovalMarginWeight: fx.spec.Rules.MinApprovalMarginWeight,
			MandatoryRoles: fx.spec.Rules.MandatoryRoles, Veto: fx.spec.Rules.Veto,
			TieBreak: fx.spec.Rules.TieBreak, RequireIndependentResolver: fx.spec.Rules.RequireIndependentResolver,
		},
	}
	legacyID := Hash(struct {
		Domain string     `json:"domain"`
		Spec   legacySpec `json:"spec"`
	}{AccordSpecHashDomain, legacy})
	if fx.spec.ID() != legacyID {
		t.Fatalf("v2.0.2 AccordSpec.ID() drifted: got %s want %s", fx.spec.ID(), legacyID)
	}
}

func TestSealedAccordSpecValidation(t *testing.T) {
	t.Parallel()
	key := sharedTestSealedTallyKey(t)

	t.Run("sub_3072_bit_keys_and_moduli_rejected", func(t *testing.T) {
		for _, badBits := range []int{-1, 0, 512, 1024, 2048, 3070, 3071, 3073} {
			if _, err := NewSealedTallyKey(badBits); !errors.Is(err, he.ErrKeyGen) {
				t.Fatalf("NewSealedTallyKey(%d) = %v, want he.ErrKeyGen", badBits, err)
			}
			if _, err := NewEncryptedLedger(badBits); err == nil {
				t.Fatalf("NewEncryptedLedger(%d) unexpectedly succeeded", badBits)
			}
		}
		for _, smallBits := range []int{512, 1024, 2048, 3071} {
			sf := newSealedAccordFixture(t, key)
			sf.fx.spec.SealedTally.PublicKey = testNexRSAModulusOfBits(t, smallBits).Bytes()
			if err := sf.fx.spec.Validate(); !errors.Is(err, ErrAccordSpec) {
				t.Fatalf("AccordSpec.Validate accepted %d-bit SealedTally.PublicKey: %v", smallBits, err)
			}
		}
	})

	t.Run("public_rejects_non_nil_sealed_tally", func(t *testing.T) {
		for _, priv := range []BallotPrivacy{"", BallotPrivacyPublic} {
			fx := newAccordFixture(t)
			fx.spec.Rules.BallotPrivacy = priv
			fx.spec.SealedTally = &SealedTallyConfig{
				PublicKey:      key.PublicKey(),
				TallyAuthority: fx.release.pub.ID(),
			}
			if err := fx.spec.Validate(); !errors.Is(err, ErrAccordSpec) {
				t.Fatalf("privacy=%q accepted non-nil SealedTally: %v", priv, err)
			}
		}
	})

	t.Run("invalid_privacy_mode", func(t *testing.T) {
		fx := newAccordFixture(t)
		fx.spec.Rules.BallotPrivacy = "homomorphic_magic"
		if err := fx.spec.Validate(); !errors.Is(err, ErrAccordSpec) {
			t.Fatalf("got %v want ErrAccordSpec", err)
		}
	})

	cases := []struct {
		name   string
		mutate func(*sealedAccordFixture)
	}{
		{"nil_sealed_tally", func(sf *sealedAccordFixture) { sf.fx.spec.SealedTally = nil }},
		{"allow_proposals_true", func(sf *sealedAccordFixture) {
			sf.fx.spec.AllowProposals = true
			sf.fx.spec.ProposalByHeight = 5
		}},
		{"empty_options", func(sf *sealedAccordFixture) { sf.fx.spec.Options = nil }},
		{"weak_public_key_leading_zero", func(sf *sealedAccordFixture) {
			sf.fx.spec.SealedTally.PublicKey = append([]byte{0}, key.PublicKey()...)
		}},
		{"weak_public_key_short", func(sf *sealedAccordFixture) {
			sf.fx.spec.SealedTally.PublicKey = []byte{1, 2, 3, 4}
		}},
		{"tally_authority_not_participant", func(sf *sealedAccordFixture) {
			sf.fx.spec.SealedTally.TallyAuthority = newAccordActor(t).pub.ID()
		}},
		{"tally_authority_lacks_resolve", func(sf *sealedAccordFixture) {
			sf.fx.spec.SealedTally.TallyAuthority = sf.fx.sre.pub.ID()
		}},
		{"invalid_utf8_tally_authority", func(sf *sealedAccordFixture) {
			sf.fx.spec.SealedTally.TallyAuthority = "bad\xffactor"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sf := newSealedAccordFixture(t, key)
			tc.mutate(&sf)
			if err := sf.fx.spec.Validate(); !errors.Is(err, ErrAccordSpec) {
				t.Fatalf("%s: got %v want ErrAccordSpec", tc.name, err)
			}
		})
	}
}

func TestSealedAccordLifecycleDecidedPrivacyAndOfflineVerify(t *testing.T) {
	t.Parallel()
	sharedKey := sharedTestSealedTallyKey(t)
	sf := newSealedAccordFixture(t, sharedKey)
	sf.fx.spec.Options = sf.fx.spec.Options[:2]
	sf.fx.spec.Options[1].ExtraMandatoryRoles = []RoleRequirement{{Role: "sre", MinApprovals: 1, MinWeight: 2}}

	a, err := NewAccord(sf.fx.spec)
	if err != nil {
		t.Fatalf("NewAccord: %v", err)
	}

	// Plaintext vote rejected on sealed accord.
	accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "plain-rejected", 2, ErrAccordSpec, func(c *AccordCommand) {
		c.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: Hash("plain")}
	})

	// Plaintext accord rejects sealed vote and sealed resolve.
	pubFx := newAccordFixture(t)
	pubAccord, err := NewAccord(pubFx.spec)
	if err != nil {
		t.Fatal(err)
	}
	dummySealed, err := EncryptSealedBallot(sf.fx.spec, a.View().ID, pubFx.sre.pub.ID(), map[string]BallotPosition{"canary-rollout": BallotApprove}, Hash("r"))
	if err != nil {
		t.Fatal(err)
	}
	accordReject(t, pubAccord, pubFx.sre, "sre-vote", "vote", "sealed-on-public", 2, ErrAccordSpec, func(c *AccordCommand) {
		c.Vote = &VotePayload{Sealed: dummySealed}
	})

	// Safety vetoes full-rollout AND votes approve on canary-rollout, dissent on full-rollout.
	accordMustApply(t, a, sf.fx.safety, "safety-vote", "veto", "safety-veto-full", 2, func(c *AccordCommand) {
		c.Veto = &VetoPayload{OptionID: "full-rollout", ReasonHash: Hash("unsafe")}
	})
	castSealedVoteWithVetoes(t, a, sf.fx.safety, "safety-vote", 3, "v-safety", map[string]BallotPosition{
		"canary-rollout": BallotApprove,
		"full-rollout":   BallotDissent,
	}, []string{"full-rollout"}, "safety-ballot")
	castSealedVote(t, a, sf.fx.sre, "sre-vote", 4, "v-sre", map[string]BallotPosition{
		"canary-rollout": BallotApprove,
	}, "sre-ballot")
	castSealedVote(t, a, sf.fx.security, "security-vote", 5, "v-sec", map[string]BallotPosition{
		"canary-rollout": BallotApprove,
	}, "sec-ballot")
	castSealedVote(t, a, sf.fx.release, "release-vote", 6, "v-rel", map[string]BallotPosition{
		"canary-rollout": BallotDissent,
		"full-rollout":   BallotApprove,
	}, "rel-ballot")

	// Second sealed ballot from same actor -> ErrAccordEquivocation.
	dupBallot, err := EncryptSealedBallot(sf.fx.spec, a.View().ID, sf.fx.sre.pub.ID(), map[string]BallotPosition{"full-rollout": BallotApprove}, Hash("dup"))
	if err != nil {
		t.Fatal(err)
	}
	accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "v-sre-dup", 6, ErrAccordEquivocation, func(c *AccordCommand) {
		c.Vote = &VotePayload{Sealed: dupBallot}
	})

	// During voting, individual choices stay hidden in View().
	midView := a.View()
	if len(midView.Votes) != 0 || len(midView.SealedBallots) != 4 {
		t.Fatalf("unexpected mid-voting view: votes=%d sealed=%d", len(midView.Votes), len(midView.SealedBallots))
	}

	// Wrong resolver (even if granted AccordPermitResolve) cannot resolve sealed accord!
	// Add a secondary closeout-only resolver to verify TallyAuthority enforcement.
	sf2 := newSealedAccordFixture(t, sharedKey)
	sf2.fx.spec.Options = sf2.fx.spec.Options[:1]
	sf2.fx.spec.Rules.MandatoryRoles = nil
	sf2.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
	sf2.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
	sf2.fx.spec.Rules.MinParticipationCount = 1
	sf2.fx.spec.Rules.MinParticipationWeight = 1
	sf2.fx.spec.Rules.MinApprovalCount = 1
	sf2.fx.spec.Rules.MinApprovalWeight = 1
	sf2.fx.spec.Rules.MinApprovalMarginWeight = 0
	closeoutActor := newAccordActor(t)
	sf2.fx.spec.Participants = append(sf2.fx.spec.Participants, closeoutActor.pub)
	sf2.fx.spec.Roles = append(sf2.fx.spec.Roles, AccordRoleGrant{
		ID: "closeout-res", Actor: closeoutActor.pub.ID(), Scope: sf2.fx.spec.Scope,
		Permissions: []AccordPermission{AccordPermitResolve}, ExpiresAtHeight: 20, LimitsHash: Hash("closeout"),
	})
	aWrongRes, err := NewAccord(sf2.fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	castSealedVote(t, aWrongRes, sf2.fx.safety, "safety-vote", 2, "v1", map[string]BallotPosition{"full-rollout": BallotApprove}, "r1")
	validTallyForWrongRes, err := sharedKey.TallyAccord(aWrongRes.Bundle())
	if err != nil {
		t.Fatal(err)
	}
	accordReject(t, aWrongRes, closeoutActor, "closeout-res", "resolve", "wrong-authority", 10, ErrAccordAuthority, func(c *AccordCommand) {
		c.Resolve = &ResolvePayload{ReasonHash: Hash("steal-resolve"), SealedTally: validTallyForWrongRes}
	})

	// Missing SealedTally on sealed accord -> ErrAccordEvidence.
	accordReject(t, a, sf.tally, "tally-resolve", "resolve", "missing-tally", 10, ErrAccordEvidence, func(c *AccordCommand) {
		c.Resolve = &ResolvePayload{ReasonHash: Hash("no-tally")}
	})

	// Honest resolve by TallyAuthority.
	finalHead := resolveSealedAccord(t, a, sharedKey, sf.tally, "tally-resolve", 10, "res-final")
	v := a.View()
	if v.Phase != AccordPhaseDecided || v.Outcome == nil || v.Outcome.WinningOptionID != "canary-rollout" {
		t.Fatalf("unexpected sealed outcome: %+v", v.Outcome)
	}
	if v.Outcome.WinningCommitment != Hash(sf.fx.canSpec) {
		t.Fatalf("commitment mismatch: got %s want %s", v.Outcome.WinningCommitment, Hash(sf.fx.canSpec))
	}
	if v.Outcome.ParticipatingCount != 4 || v.Outcome.ParticipatingWeight != 7 {
		t.Fatalf("unexpected participation: count=%d weight=%d", v.Outcome.ParticipatingCount, v.Outcome.ParticipatingWeight)
	}
	if len(v.Outcome.WinningOptionDissents) != 0 || len(v.Votes) != 0 {
		t.Fatalf("individual votes/dissents leaked after resolution: votes=%d dissents=%d", len(v.Votes), len(v.Outcome.WinningOptionDissents))
	}
	for _, tl := range v.Outcome.Tallies {
		if len(tl.Approvers) != 0 || len(tl.Dissenters) != 0 || len(tl.Abstainers) != 0 {
			t.Fatalf("tally %s leaked voter lists: %+v", tl.OptionID, tl)
		}
		if tl.OptionID == "canary-rollout" {
			// safety(2)+sre(2)+sec(1) = count 3, weight 5; release(2) dissented -> count 1, weight 2.
			if tl.ApproveCount != 3 || tl.ApproveWeight != 5 || tl.DissentCount != 1 || tl.DissentWeight != 2 || len(tl.MissingRoles) != 0 {
				t.Fatalf("unexpected canary tally: %+v", tl)
			}
		}
		if tl.OptionID == "full-rollout" {
			if !tl.VetoEffective || tl.ApproveCount != 1 || tl.ApproveWeight != 2 || tl.DissentCount != 1 || tl.DissentWeight != 2 {
				t.Fatalf("unexpected full-rollout tally: %+v", tl)
			}
		}
	}

	// Offline JSON round-trip verification with zero private keys + downstream protocol binding.
	rawBundle, err := json.Marshal(a.Bundle())
	if err != nil {
		t.Fatal(err)
	}
	var received AccordBundle
	if err := json.Unmarshal(rawBundle, &received); err != nil {
		t.Fatal(err)
	}
	if _, verified, err := AuthorizeProtocolFromAccord(received, v.ID, finalHead, sf.fx.canSpec); err != nil {
		t.Fatalf("AuthorizeProtocolFromAccord: %v", err)
	} else if verified.Outcome.Hash() != v.Outcome.Hash() {
		t.Fatalf("verified outcome hash mismatch")
	}

	// Persist in AccordStore, reload from disk, and verify bundle offline.
	sfStore := newSealedAccordFixture(t, sharedKey)
	sfStore.fx.spec.Options = sfStore.fx.spec.Options[:1]
	sfStore.fx.spec.Rules.MandatoryRoles = nil
	sfStore.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
	sfStore.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
	sfStore.fx.spec.Rules.MinParticipationCount = 1
	sfStore.fx.spec.Rules.MinParticipationWeight = 1
	sfStore.fx.spec.Rules.MinApprovalCount = 1
	sfStore.fx.spec.Rules.MinApprovalWeight = 1
	sfStore.fx.spec.Rules.MinApprovalMarginWeight = 0
	store, err := OpenAccordStore(filepath.Join(t.TempDir(), "sealed-accords"), bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sid, err := store.Create(sfStore.fx.spec)
	if err != nil {
		t.Fatalf("store.Create: %v", err)
	}
	sbStore, err := EncryptSealedBallot(sfStore.fx.spec, sid, sfStore.fx.safety.pub.ID(), map[string]BallotPosition{"full-rollout": BallotApprove}, Hash("store-v1"))
	if err != nil {
		t.Fatal(err)
	}
	vStoreCmd, err := store.Prepare(sid, sfStore.fx.safety.pub.ID(), "safety-vote", sfStore.fx.spec.Scope, "vote", "store-v1", 2)
	if err != nil {
		t.Fatal(err)
	}
	vStoreCmd.Vote = &VotePayload{Sealed: sbStore}
	vStoreSig, err := SignAccordCommand(sfStore.fx.safety.id, vStoreCmd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(sid, vStoreCmd, vStoreSig, 2); err != nil {
		t.Fatalf("store.Apply(vote): %v", err)
	}
	preStoreBundle, err := store.Export(sid)
	if err != nil {
		t.Fatal(err)
	}
	storeProof, err := sharedKey.TallyAccord(preStoreBundle)
	if err != nil {
		t.Fatal(err)
	}
	rStoreCmd, err := store.Prepare(sid, sfStore.tally.pub.ID(), "tally-resolve", sfStore.fx.spec.Scope, "resolve", "store-res", 10)
	if err != nil {
		t.Fatal(err)
	}
	rStoreCmd.Resolve = &ResolvePayload{ReasonHash: Hash("store-res"), SealedTally: storeProof}
	rStoreSig, err := SignAccordCommand(sfStore.tally.id, rStoreCmd)
	if err != nil {
		t.Fatal(err)
	}
	storeFinalHead, err := store.Apply(sid, rStoreCmd, rStoreSig, 10)
	if err != nil {
		t.Fatalf("store.Apply(resolve): %v", err)
	}
	exported, err := store.Export(sid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccordBundle(exported, sid, storeFinalHead); err != nil {
		t.Fatalf("VerifyAccordBundle(store export): %v", err)
	}
	if _, _, err := AuthorizeProtocolFromAccord(exported, sid, storeFinalHead, sfStore.fx.canSpec); !errors.Is(err, ErrAccordBinding) {
		t.Fatalf("expected ErrAccordBinding for mismatched protocol spec, got %v", err)
	}
}

func TestSealedAccordRulesDeadlocksVetoesRolesAndZeroBallots(t *testing.T) {
	t.Parallel()
	sharedKey := sharedTestSealedTallyKey(t)

	t.Run("zero_ballots_deadlock_quorum_and_threshold", func(t *testing.T) {
		t.Parallel()
		sf := newSealedAccordFixture(t, sharedKey)
		sf.fx.spec.Options = sf.fx.spec.Options[:1]
		sf.fx.spec.Rules.MandatoryRoles = nil
		sf.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sf.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		a, err := NewAccord(sf.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		head := resolveSealedAccord(t, a, sharedKey, sf.tally, "tally-resolve", 10, "res-0")
		out := a.View().Outcome
		if out.Phase != AccordPhaseDeadlocked || out.DeadlockReason != DeadlockNoQuorum || out.ParticipatingCount != 0 {
			t.Fatalf("expected DeadlockNoQuorum, got %+v", out)
		}
		if _, err := VerifyAccordBundle(a.Bundle(), a.View().ID, head); err != nil {
			t.Fatalf("VerifyAccordBundle(0 ballots): %v", err)
		}

		// With 0 quorum required, 0 ballots -> DeadlockNoThresholdMet.
		sf2 := newSealedAccordFixture(t, sharedKey)
		sf2.fx.spec.Options = sf2.fx.spec.Options[:1]
		sf2.fx.spec.Rules.MandatoryRoles = nil
		sf2.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sf2.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		sf2.fx.spec.Rules.MinParticipationCount = 0
		sf2.fx.spec.Rules.MinParticipationWeight = 0
		a2, err := NewAccord(sf2.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		resolveSealedAccord(t, a2, sharedKey, sf2.tally, "tally-resolve", 10, "res-0-thresh")
		if a2.View().Outcome.DeadlockReason != DeadlockNoThresholdMet {
			t.Fatalf("expected DeadlockNoThresholdMet, got %+v", a2.View().Outcome)
		}
	})

	t.Run("overridable_veto_and_mandatory_role", func(t *testing.T) {
		t.Parallel()
		sf := newSealedAccordFixture(t, sharedKey)
		sf.fx.spec.Options = []AccordOption{sf.fx.spec.Options[0], sf.fx.spec.Options[2]}
		sf.fx.spec.Rules.BallotMode = BallotSingleChoice
		sf.fx.spec.Rules.MinParticipationCount = 2
		sf.fx.spec.Rules.MinParticipationWeight = 4
		sf.fx.spec.Rules.MinApprovalCount = 2
		sf.fx.spec.Rules.MinApprovalWeight = 3
		sf.fx.spec.Rules.MinApprovalMarginWeight = 0
		sf.fx.spec.Rules.MandatoryRoles = []RoleRequirement{{Role: "sre", MinApprovals: 1, MinWeight: 2}}
		sf.fx.spec.Rules.Veto = VetoPolicy{
			Mode:               VetoOverridable,
			MaxVetoesPerActor:  2,
			OverrideWeight:     4,
			AllowedDomainRoles: []string{"safety"},
		}
		a, err := NewAccord(sf.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		accordMustApply(t, a, sf.fx.safety, "safety-vote", "veto", "veto-full", 2, func(c *AccordCommand) {
			c.Veto = &VetoPayload{OptionID: "full-rollout", ReasonHash: Hash("risk")}
		})
		// Safety vetoes full-rollout, dissents on full-rollout, and approves hold-release.
		castSealedVoteWithVetoes(t, a, sf.fx.safety, "safety-vote", 3, "v-saf", map[string]BallotPosition{
			"full-rollout": BallotDissent,
			"hold-release": BallotApprove,
		}, []string{"full-rollout"}, "r-saf")
		// release(2) + sre(2) = weight 4 overrides safety veto on full-rollout!
		castSealedVote(t, a, sf.fx.release, "release-vote", 3, "v-rel", map[string]BallotPosition{
			"full-rollout": BallotApprove,
		}, "r-rel")
		castSealedVote(t, a, sf.fx.sre, "sre-vote", 4, "v-sre", map[string]BallotPosition{
			"full-rollout": BallotApprove,
		}, "r-sre")

		head := resolveSealedAccord(t, a, sharedKey, sf.tally, "tally-resolve", 10, "res-over")
		out := a.View().Outcome
		if out.Phase != AccordPhaseDecided || out.WinningOptionID != "full-rollout" || len(out.WinningOptionVetoes) != 1 {
			t.Fatalf("expected overridden veto win on full-rollout, got %+v", out)
		}
		if _, err := VerifyAccordBundle(a.Bundle(), a.View().ID, head); err != nil {
			t.Fatalf("VerifyAccordBundle(overridable veto): %v", err)
		}
	})

	t.Run("missing_mandatory_role_deadlocks_even_with_weight", func(t *testing.T) {
		t.Parallel()
		sf := newSealedAccordFixture(t, sharedKey)
		sf.fx.spec.Options = []AccordOption{sf.fx.spec.Options[1]}
		sf.fx.spec.Rules.MinParticipationCount = 2
		sf.fx.spec.Rules.MinParticipationWeight = 3
		sf.fx.spec.Rules.MinApprovalCount = 2
		sf.fx.spec.Rules.MinApprovalWeight = 3
		sf.fx.spec.Rules.MinApprovalMarginWeight = 0
		sf.fx.spec.Rules.MandatoryRoles = []RoleRequirement{{Role: "safety", MinApprovals: 1, MinWeight: 2}}
		a, err := NewAccord(sf.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		// release(2) + sre(2) = count 2 weight 4 approve, safety abstains -> missing mandatory safety role!
		castSealedVote(t, a, sf.fx.release, "release-vote", 2, "v1", map[string]BallotPosition{"canary-rollout": BallotApprove}, "r1")
		castSealedVote(t, a, sf.fx.sre, "sre-vote", 3, "v2", map[string]BallotPosition{"canary-rollout": BallotApprove}, "r2")
		castSealedVote(t, a, sf.fx.safety, "safety-vote", 4, "v3", map[string]BallotPosition{"canary-rollout": BallotAbstain}, "r3")

		resolveSealedAccord(t, a, sharedKey, sf.tally, "tally-resolve", 10, "res-missing-role")
		out := a.View().Outcome
		if out.Phase != AccordPhaseDeadlocked || out.DeadlockReason != DeadlockNoThresholdMet {
			t.Fatalf("expected DeadlockNoThresholdMet, got %+v", out)
		}
		for _, tl := range out.Tallies {
			if tl.OptionID == "canary-rollout" && !slices.Contains(tl.MissingRoles, "safety") {
				t.Fatalf("canary-rollout should miss safety role: %+v", tl)
			}
		}
	})

	t.Run("all_vetoed_and_tie_deadlock_and_expire", func(t *testing.T) {
		t.Parallel()
		sf := newSealedAccordFixture(t, sharedKey)
		sf.fx.spec.Options = []AccordOption{sf.fx.spec.Options[1]}
		sf.fx.spec.Rules.MandatoryRoles = nil
		sf.fx.spec.Rules.MinParticipationCount = 2
		sf.fx.spec.Rules.MinParticipationWeight = 3
		sf.fx.spec.Rules.MinApprovalCount = 2
		sf.fx.spec.Rules.MinApprovalWeight = 3
		sf.fx.spec.Rules.MinApprovalMarginWeight = 0
		a, err := NewAccord(sf.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		castSealedVote(t, a, sf.fx.release, "release-vote", 2, "v1", map[string]BallotPosition{"canary-rollout": BallotApprove}, "r1")
		castSealedVote(t, a, sf.fx.sre, "sre-vote", 3, "v2", map[string]BallotPosition{"canary-rollout": BallotApprove}, "r2")
		accordMustApply(t, a, sf.fx.safety, "safety-vote", "veto", "vt", 4, func(c *AccordCommand) {
			c.Veto = &VetoPayload{OptionID: "canary-rollout", ReasonHash: Hash("block")}
		})
		resolveSealedAccord(t, a, sharedKey, sf.tally, "tally-resolve", 10, "res-vetoed")
		if a.View().Outcome.DeadlockReason != DeadlockAllVetoed {
			t.Fatalf("expected DeadlockAllVetoed, got %+v", a.View().Outcome)
		}

		// Tie deadlock + expire participation check.
		sfTie := newSealedAccordFixture(t, sharedKey)
		sfTie.fx.spec.Options = sfTie.fx.spec.Options[:2]
		sfTie.fx.spec.Rules.MandatoryRoles = nil
		sfTie.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sfTie.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		sfTie.fx.spec.Rules.MinParticipationCount = 2
		sfTie.fx.spec.Rules.MinParticipationWeight = 2
		sfTie.fx.spec.Rules.MinApprovalCount = 1
		sfTie.fx.spec.Rules.MinApprovalWeight = 2
		sfTie.fx.spec.Rules.MinApprovalMarginWeight = 0
		sfTie.fx.spec.Rules.TieBreak = TieBreakDeadlock
		aTie, err := NewAccord(sfTie.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		castSealedVote(t, aTie, sfTie.fx.release, "release-vote", 2, "v1", map[string]BallotPosition{"full-rollout": BallotApprove}, "r1")
		castSealedVote(t, aTie, sfTie.fx.sre, "sre-vote", 3, "v2", map[string]BallotPosition{"canary-rollout": BallotApprove}, "r2")
		resolveSealedAccord(t, aTie, sharedKey, sfTie.tally, "tally-resolve", 10, "res-tie")
		outTie := aTie.View().Outcome
		if outTie.DeadlockReason != DeadlockTie || !slices.Equal(outTie.TiedOptionIDs, []string{"canary-rollout", "full-rollout"}) {
			t.Fatalf("expected DeadlockTie [canary-rollout, full-rollout], got %+v", outTie)
		}

		// Expire preserves sealed participation without fabricating tallies.
		sfExp := newSealedAccordFixture(t, sharedKey)
		sfExp.fx.spec.Options = sfExp.fx.spec.Options[:1]
		sfExp.fx.spec.Rules.MandatoryRoles = nil
		sfExp.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sfExp.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		aExp, err := NewAccord(sfExp.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		castSealedVote(t, aExp, sfExp.fx.release, "release-vote", 2, "v1", map[string]BallotPosition{"full-rollout": BallotApprove}, "r1")
		expHead := accordMustApply(t, aExp, sfExp.tally, "tally-resolve", "expire", "exp", 20, func(c *AccordCommand) {
			c.Expire = &ExpirePayload{ReasonHash: Hash("expired")}
		})
		expView := aExp.View()
		if expView.Phase != AccordPhaseExpired || expView.Outcome.ParticipatingCount != 1 || expView.Outcome.ParticipatingWeight != 2 || len(expView.Outcome.Tallies) != 0 {
			t.Fatalf("unexpected expired sealed view: %+v", expView.Outcome)
		}
		if _, err := VerifyAccordBundle(aExp.Bundle(), expView.ID, expHead); err != nil {
			t.Fatalf("VerifyAccordBundle(expired): %v", err)
		}
	})
}

func TestSealedAccordAdversarialProofAttacksAndReplay(t *testing.T) {
	t.Parallel()
	sharedKey := sharedTestSealedTallyKey(t)
	pub, err := he.FromPublic(sharedKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	sf := newSealedAccordFixture(t, sharedKey)
	sf.fx.spec.Options = sf.fx.spec.Options[:2]
	sf.fx.spec.Rules.BallotMode = BallotSingleChoice
	a, err := NewAccord(sf.fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	accordID := a.View().ID
	actorID := sf.fx.sre.pub.ID()

	validBallot, err := EncryptSealedBallot(sf.fx.spec, accordID, actorID, map[string]BallotPosition{"canary-rollout": BallotApprove}, Hash("ok"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("forged_or_proof_and_tampered_ciphertext", func(t *testing.T) {
		bad := cloneSealedBallotPayload(validBallot)
		bad.Options[0].ApproveProof[len(bad.Options[0].ApproveProof)-2] ^= 0xff
		accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "bad-or", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: bad}
		})

		badCT := cloneSealedBallotPayload(validBallot)
		badCT.Options[0].ApproveCT[len(badCT.Options[0].ApproveCT)-1] ^= 0x01
		accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "bad-ct", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: badCT}
		})
	})

	t.Run("approve_and_dissent_simultaneous_attack", func(t *testing.T) {
		// Encrypt BOTH approve=1 and dissent=1 with valid individual proofs; ExclusiveProof MUST fail!
		bad := cloneSealedBallotPayload(validBallot)
		appCT, appR, err := pub.EncryptBitWithR(1)
		if err != nil {
			t.Fatal(err)
		}
		disCT, disR, err := pub.EncryptBitWithR(1)
		if err != nil {
			t.Fatal(err)
		}
		optID := bad.Options[0].OptionID
		bad.Options[0].ApproveCT = appCT
		bad.Options[0].ApproveProof, err = pub.ProveBit(new(big.Int).SetBytes(appCT), appR, 1, sealedProofDomain(accordID, actorID, optID, sealedSlotApprove))
		if err != nil {
			t.Fatal(err)
		}
		bad.Options[0].DissentCT = disCT
		bad.Options[0].DissentProof, err = pub.ProveBit(new(big.Int).SetBytes(disCT), disR, 1, sealedProofDomain(accordID, actorID, optID, sealedSlotDissent))
		if err != nil {
			t.Fatal(err)
		}
		// ProveBit cannot prove sum=2 as {0,1}; leave old ExclusiveProof -> must reject!
		exclCT, _ := pub.Add(appCT, disCT)
		if _, err := pub.ProveBit(new(big.Int).SetBytes(exclCT), pub.MulUnits(appR, disR), 1, sealedProofDomain(accordID, actorID, optID, sealedSlotExclusive)); err == nil {
			t.Fatal("ProveBit unexpectedly proved approve+dissent=2 as bit 1")
		}
		accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "both-app-dis", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: bad}
		})
	})

	t.Run("single_choice_double_approve_attack", func(t *testing.T) {
		if _, err := EncryptSealedBallot(sf.fx.spec, accordID, actorID, map[string]BallotPosition{
			"canary-rollout": BallotApprove,
			"full-rollout":   BallotApprove,
		}, Hash("double")); !errors.Is(err, ErrAccordEquivocation) {
			t.Fatalf("EncryptSealedBallot allowed double approve: %v", err)
		}

		// Manually assemble two valid option approvals (opts 0 and 1); SingleChoiceProof fails!
		bad := cloneSealedBallotPayload(validBallot)
		// Option 1 (full-rollout) set to Approve=1, Dissent=0 with valid per-option proofs.
		appCT, appR, _ := pub.EncryptBitWithR(1)
		disCT, disR, _ := pub.EncryptBitWithR(0)
		optID := bad.Options[1].OptionID
		bad.Options[1].ApproveCT = appCT
		bad.Options[1].ApproveProof, _ = pub.ProveBit(new(big.Int).SetBytes(appCT), appR, 1, sealedProofDomain(accordID, actorID, optID, sealedSlotApprove))
		bad.Options[1].DissentCT = disCT
		bad.Options[1].DissentProof, _ = pub.ProveBit(new(big.Int).SetBytes(disCT), disR, 0, sealedProofDomain(accordID, actorID, optID, sealedSlotDissent))
		exclCT, _ := pub.Add(appCT, disCT)
		bad.Options[1].ExclusiveProof, _ = pub.ProveBit(new(big.Int).SetBytes(exclCT), pub.MulUnits(appR, disR), 1, sealedProofDomain(accordID, actorID, optID, sealedSlotExclusive))
		accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "double-approve", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: bad}
		})
	})

	t.Run("cross_accord_voter_option_and_slot_replay", func(t *testing.T) {
		// Cross-accord replay: build second Accord with identical participants/options, different Nonce.
		sfB := newSealedAccordFixture(t, sharedKey)
		sfB.fx.spec.Options = sfB.fx.spec.Options[:2]
		sfB.fx.spec.Nonce = "other-sealed-accord"
		sfB.fx.spec.Rules.BallotMode = BallotSingleChoice
		aB, err := NewAccord(sfB.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		accordReject(t, aB, sfB.fx.sre, "sre-vote", "vote", "cross-accord", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: cloneSealedBallotPayload(validBallot)}
		})

		// Cross-voter replay: release submits sre's sealed ballot.
		accordReject(t, a, sf.fx.release, "release-vote", "vote", "cross-voter", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: cloneSealedBallotPayload(validBallot)}
		})

		// Cross-option replay: swap canary-rollout and full-rollout ciphertexts/proofs (keep OptionIDs in sorted order).
		swapped := cloneSealedBallotPayload(validBallot)
		swapped.Options[0], swapped.Options[1] = swapped.Options[1], swapped.Options[0]
		swapped.Options[0].OptionID, swapped.Options[1].OptionID = swapped.Options[1].OptionID, swapped.Options[0].OptionID
		accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "cross-option", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: swapped}
		})

		// Cross-slot replay: copy ApproveCT+ApproveProof into DissentCT+DissentProof on option 0.
		slotReplay := cloneSealedBallotPayload(validBallot)
		slotReplay.Options[0].DissentCT = slices.Clone(slotReplay.Options[0].ApproveCT)
		slotReplay.Options[0].DissentProof = slices.Clone(slotReplay.Options[0].ApproveProof)
		accordReject(t, a, sf.fx.sre, "sre-vote", "vote", "cross-slot", 2, ErrAccordEvidence, func(c *AccordCommand) {
			c.Vote = &VotePayload{Sealed: slotReplay}
		})
	})

	t.Run("forged_tally_weight_inflation_and_offline_tamper", func(t *testing.T) {
		t.Parallel()
		sfT := newSealedAccordFixture(t, sharedKey)
		sfT.fx.spec.Options = sfT.fx.spec.Options[:2]
		sfT.fx.spec.Rules.MandatoryRoles = []RoleRequirement{{Role: "safety", MinApprovals: 1, MinWeight: 2}}
		sfT.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sfT.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		sfT.fx.spec.Rules.MinParticipationCount = 2
		sfT.fx.spec.Rules.MinParticipationWeight = 3
		sfT.fx.spec.Rules.MinApprovalCount = 2
		sfT.fx.spec.Rules.MinApprovalWeight = 3
		sfT.fx.spec.Rules.MinApprovalMarginWeight = 0
		aT, err := NewAccord(sfT.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		castSealedVote(t, aT, sfT.fx.safety, "safety-vote", 2, "v1", map[string]BallotPosition{"canary-rollout": BallotApprove}, "r1")
		castSealedVote(t, aT, sfT.fx.sre, "sre-vote", 3, "v2", map[string]BallotPosition{"canary-rollout": BallotApprove}, "r2")

		honestTally, err := sharedKey.TallyAccord(aT.Bundle())
		if err != nil {
			t.Fatal(err)
		}

		// 1. Inflate ApproveWeight without changing proof (and within partWeight).
		inflated := cloneSealedTallyProof(honestTally)
		inflated.Options[0].ApproveWeight++
		accordReject(t, aT, sfT.tally, "tally-resolve", "resolve", "inflate-w", 10, ErrAccordEvidence, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("bad"), SealedTally: inflated}
		})

		// 2. Inflate ApproveCount.
		inflatedCnt := cloneSealedTallyProof(honestTally)
		inflatedCnt.Options[0].ApproveCount++
		accordReject(t, aT, sfT.tally, "tally-resolve", "resolve", "inflate-c", 10, ErrAccordEvidence, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("bad"), SealedTally: inflatedCnt}
		})

		// 3. Inflate RoleTallies weight.
		inflatedRole := cloneSealedTallyProof(honestTally)
		inflatedRole.Options[0].RoleTallies[0].ApproveWeight--
		accordReject(t, aT, sfT.tally, "tally-resolve", "resolve", "tamper-role", 10, ErrAccordEvidence, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("bad"), SealedTally: inflatedRole}
		})

		// 4. Missing option / extra role tally.
		missingOpt := cloneSealedTallyProof(honestTally)
		missingOpt.Options = missingOpt.Options[:1]
		accordReject(t, aT, sfT.tally, "tally-resolve", "resolve", "missing-opt", 10, ErrAccordEvidence, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("bad"), SealedTally: missingOpt}
		})

		extraRole := cloneSealedTallyProof(honestTally)
		extraRole.Options[0].RoleTallies = append(extraRole.Options[0].RoleTallies, extraRole.Options[0].RoleTallies[0])
		accordReject(t, aT, sfT.tally, "tally-resolve", "resolve", "extra-role", 10, ErrAccordEvidence, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("bad"), SealedTally: extraRole}
		})

		// Commit honest resolve, then tamper exported AccordBundle and ensure VerifyAccordBundle fails!
		finalHead := accordMustApply(t, aT, sfT.tally, "tally-resolve", "resolve", "res-honest", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("ok"), SealedTally: honestTally}
		})
		bTampered := aT.Bundle()
		bTampered.Events[0].Command.Vote.Sealed.Options[0].ApproveCT[0] ^= 0x01
		if _, err := VerifyAccordBundle(bTampered, aT.View().ID, finalHead); err == nil {
			t.Fatal("VerifyAccordBundle accepted tampered sealed ballot ciphertext")
		}
	})

	t.Run("prime_power_modulus_rejected_by_gmr_on_resolve", func(t *testing.T) {
		t.Parallel()
		// Sub-3072 prime power N = 65539^65 (~1040 bits) is rejected up front by FromPublic.
		p := big.NewInt(65539)
		nSub3072 := new(big.Int).Exp(p, big.NewInt(65), nil)
		sfSub := newSealedAccordFixture(t, sharedKey)
		sfSub.fx.spec.SealedTally.PublicKey = nSub3072.Bytes()
		if err := sfSub.fx.spec.Validate(); !errors.Is(err, ErrAccordSpec) {
			t.Fatalf("AccordSpec.Validate accepted sub-3072 prime power N=65539^65: %v", err)
		}

		// Construct N = 65539^193 (3089 bits >= 3072, all factors > 65537, non-square) which passes FromPublic
		// but fails the 128-bit GMR coprimality NIZK in he.VerifyEqual at resolve time!
		nLarge := new(big.Int).Exp(p, big.NewInt(193), nil)
		sfGMR := newSealedAccordFixture(t, sharedKey)
		sfGMR.fx.spec.SealedTally.PublicKey = nLarge.Bytes()
		sfGMR.fx.spec.Rules.MandatoryRoles = nil
		sfGMR.fx.spec.Rules.MinParticipationCount = 0
		sfGMR.fx.spec.Rules.MinParticipationWeight = 0
		aGMR, err := NewAccord(sfGMR.fx.spec)
		if err != nil {
			t.Fatalf("NewAccord with N=65539^193: %v", err)
		}
		fakeProof, _ := json.Marshal(struct {
			As [][]byte `json:"as"`
			Zs [][]byte `json:"zs"`
			R  [][]byte `json:"r"`
		}{
			As: [][]byte{{1}, {1}, {1}, {1}, {1}, {1}, {1}, {1}},
			Zs: [][]byte{{1}, {1}, {1}, {1}, {1}, {1}, {1}, {1}},
			R:  [][]byte{{2}, {2}, {2}, {2}, {2}, {2}, {2}, {2}},
		})
		fakeTally := &SealedTallyProof{Options: make([]SealedOptionTallyProof, len(sfGMR.fx.spec.Options))}
		sortedOpts := slices.Clone(sfGMR.fx.spec.Options)
		slices.SortFunc(sortedOpts, func(x, y AccordOption) int { return strings.Compare(x.ID, y.ID) })
		for i, o := range sortedOpts {
			fakeTally.Options[i] = SealedOptionTallyProof{
				OptionID:           o.ID,
				ApproveCountProof:  fakeProof,
				ApproveWeightProof: fakeProof,
				DissentCountProof:  fakeProof,
				DissentWeightProof: fakeProof,
			}
		}
		accordReject(t, aGMR, sfGMR.tally, "tally-resolve", "resolve", "gmr-forged", 10, ErrAccordEvidence, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("gmr"), SealedTally: fakeTally}
		})
	})

	t.Run("size_caps_512kib_sealed_vs_64kib_plaintext_and_concurrency", func(t *testing.T) {
		t.Parallel()
		// Build a 4-option sealed accord so vote + resolve exceed 64 KiB but remain <= 4 MiB (maxSealedCommandBytes).
		sfBig := newSealedAccordFixture(t, sharedKey)
		sfBig.fx.spec.Rules.MandatoryRoles = nil
		sfBig.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sfBig.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		sfBig.fx.spec.Rules.MinParticipationCount = 1
		sfBig.fx.spec.Rules.MinParticipationWeight = 1
		sfBig.fx.spec.Rules.MinApprovalCount = 1
		sfBig.fx.spec.Rules.MinApprovalWeight = 1
		sfBig.fx.spec.Rules.MinApprovalMarginWeight = 0
		sfBig.fx.spec.Options = nil
		for i := 0; i < 4; i++ {
			sfBig.fx.spec.Options = append(sfBig.fx.spec.Options, AccordOption{
				ID: fmt.Sprintf("opt-%02d", i), Title: fmt.Sprintf("Option %d", i), Priority: uint32(i + 1),
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash(fmt.Sprintf("act-%d", i))},
			})
		}
		aBig, err := NewAccord(sfBig.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		sealedBig, err := EncryptSealedBallot(sfBig.fx.spec, aBig.View().ID, sfBig.fx.sre.pub.ID(), map[string]BallotPosition{"opt-03": BallotApprove}, Hash("big"))
		if err != nil {
			t.Fatal(err)
		}
		voteCmd := aBig.Prepare(sfBig.fx.sre.pub.ID(), "sre-vote", sfBig.fx.spec.Scope, "vote", "big-v1", 2)
		voteCmd.Vote = &VotePayload{Sealed: sealedBig}
		voteBytes, _ := json.Marshal(voteCmd)
		if len(voteBytes) <= maxAccordCommandBytes || len(voteBytes) > maxSealedCommandBytes {
			t.Fatalf("unexpected 4-option sealed vote byte size: %d", len(voteBytes))
		}
		voteSig, err := SignAccordCommand(sfBig.fx.sre.id, voteCmd)
		if err != nil {
			t.Fatalf("SignAccordCommand(4-option sealed vote): %v", err)
		}
		if _, err := aBig.Apply(voteCmd, voteSig, 2); err != nil {
			t.Fatalf("Apply(4-option sealed vote): %v", err)
		}

		tallyBig, err := sharedKey.TallyAccord(aBig.Bundle())
		if err != nil {
			t.Fatal(err)
		}
		resCmd := aBig.Prepare(sfBig.tally.pub.ID(), "tally-resolve", sfBig.fx.spec.Scope, "resolve", "big-res", 10)
		resCmd.Resolve = &ResolvePayload{ReasonHash: Hash("big-res"), SealedTally: tallyBig}
		resBytes, _ := json.Marshal(resCmd)
		if len(resBytes) <= maxAccordCommandBytes || len(resBytes) > maxSealedCommandBytes {
			t.Fatalf("unexpected 4-option sealed resolve byte size: %d", len(resBytes))
		}
		resSig, err := SignAccordCommand(sfBig.tally.id, resCmd)
		if err != nil {
			t.Fatalf("SignAccordCommand(4-option sealed resolve): %v", err)
		}
		finalHead, err := aBig.Apply(resCmd, resSig, 10)
		if err != nil {
			t.Fatalf("Apply(4-option sealed resolve): %v", err)
		}
		if aBig.View().Outcome.WinningOptionID != "opt-03" {
			t.Fatalf("unexpected winner: %+v", aBig.View().Outcome)
		}

		// Plaintext vote command exceeding 64 KiB MUST still be rejected.
		pubBig, err := NewAccord(newAccordFixture(t).spec)
		if err != nil {
			t.Fatal(err)
		}
		oversizedPlain := pubBig.Prepare(sfBig.fx.sre.pub.ID(), "sre-vote", sfBig.fx.spec.Scope, "vote", strings.Repeat("r", 128), 2)
		oversizedPlain.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: strings.Repeat("a", maxAccordCommandBytes+100)}
		if _, err := SignAccordCommand(sfBig.fx.sre.id, oversizedPlain); !errors.Is(err, ErrAccordSpec) {
			t.Fatalf("SignAccordCommand accepted oversized plaintext vote: %v", err)
		}

		// Concurrent VerifyAccordBundle under -race.
		bundle := aBig.Bundle()
		aid := aBig.View().ID
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := VerifyAccordBundle(bundle, aid, finalHead); err != nil {
					t.Errorf("concurrent VerifyAccordBundle failed: %v", err)
				}
			}()
		}
		wg.Wait()
	})
}

func TestSealedTallyKey_ExportRestoreAndTally(t *testing.T) {
	t.Parallel()
	if he.MinPaillierBits != 3072 || he.DefaultPaillierBits != 3072 {
		t.Fatalf("unexpected he constants: Min=%d Default=%d, want 3072/3072", he.MinPaillierBits, he.DefaultPaillierBits)
	}
	key, err := NewSealedTallyKey(he.DefaultPaillierBits)
	if err != nil {
		t.Fatalf("NewSealedTallyKey(%d): %v", he.DefaultPaillierBits, err)
	}
	if gotBits := new(big.Int).SetBytes(key.PublicKey()).BitLen(); gotBits != 3072 || len(key.PublicKey()) != 384 {
		t.Fatalf("unexpected key modulus size: %d bits (%d bytes), want 3072 bits (384 bytes)", gotBits, len(key.PublicKey()))
	}
	ledger, err := NewEncryptedLedger(he.DefaultPaillierBits)
	if err != nil {
		t.Fatalf("NewEncryptedLedger(%d): %v", he.DefaultPaillierBits, err)
	}
	if gotBits := new(big.Int).SetBytes(ledger.PublicModulus()).BitLen(); gotBits != 3072 {
		t.Fatalf("unexpected ledger modulus size: %d bits, want 3072", gotBits)
	}

	// Nil receiver fails closed.
	var nilKey *SealedTallyKey
	if _, err := nilKey.ExportPrivateState(); !errors.Is(err, ErrAccordAuthority) {
		t.Fatalf("nil ExportPrivateState: got %v, want ErrAccordAuthority", err)
	}

	// Export -> JSON round-trip -> Restore preserves exact public modulus.
	state, err := key.ExportPrivateState()
	if err != nil {
		t.Fatalf("ExportPrivateState: %v", err)
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal SealedTallyPrivateState: %v", err)
	}
	var decoded SealedTallyPrivateState
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal SealedTallyPrivateState: %v", err)
	}
	restored, err := RestoreSealedTallyKey(decoded)
	if err != nil {
		t.Fatalf("RestoreSealedTallyKey: %v", err)
	}
	if !bytes.Equal(restored.PublicKey(), key.PublicKey()) {
		t.Fatalf("restored PublicKey mismatch")
	}

	// Mutating exported slices must not corrupt the original key or restored key.
	state.Lambda[0] ^= 0xff
	if _, err := RestoreSealedTallyKey(state); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("tampered Lambda accepted: %v", err)
	}
	badVer := decoded
	badVer.Version = 99
	if _, err := RestoreSealedTallyKey(badVer); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("bad version accepted: %v", err)
	}

	// End-to-end sealed Accord tallied exclusively by the restored key.
	sf := newSealedAccordFixture(t, key)
	sf.fx.spec.Options = []AccordOption{sf.fx.spec.Options[1]}
	sf.fx.spec.Rules.MinParticipationCount = 1
	sf.fx.spec.Rules.MinParticipationWeight = 1
	sf.fx.spec.Rules.MinApprovalCount = 1
	sf.fx.spec.Rules.MinApprovalWeight = 1
	sf.fx.spec.Rules.MinApprovalMarginWeight = 0
	sf.fx.spec.Rules.MandatoryRoles = nil
	sf.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
	sf.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
	sf.fx.spec.Evidence = nil
	sf.fx.spec.Options[0].Guard = OptionGuard{}
	sf.fx.spec.Options[0].ExtraMandatoryRoles = nil
	a, err := NewAccord(sf.fx.spec)
	if err != nil {
		t.Fatalf("NewAccord: %v", err)
	}
	castSealedVote(t, a, sf.fx.sre, "sre-vote", 2, "restore-v1", map[string]BallotPosition{
		"canary-rollout": BallotApprove,
	}, "approve canary")
	finalHead := resolveSealedAccord(t, a, restored, sf.tally, "tally-resolve", 10, "restore-res")
	view, err := VerifyAccordBundle(a.Bundle(), a.View().ID, finalHead)
	if err != nil {
		t.Fatalf("VerifyAccordBundle after restored tally: %v", err)
	}
	if view.Outcome == nil || view.Outcome.WinningOptionID != "canary-rollout" {
		t.Fatalf("unexpected outcome: %+v", view.Outcome)
	}
}

func TestRunParallelOrderedDeterministicAndBounds(t *testing.T) {
	if got := resolveSealedWorkers(0, 0); got != 1 {
		t.Fatalf("resolveSealedWorkers(0, 0) = %d, want 1", got)
	}
	if got := resolveSealedWorkers(1, 0); got != 1 {
		t.Fatalf("resolveSealedWorkers(1, 0) = %d, want 1", got)
	}
	if got := resolveSealedWorkers(10, 1); got != 1 {
		t.Fatalf("resolveSealedWorkers(10, 1) = %d, want 1", got)
	}
	if got := resolveSealedWorkers(4, 16); got != 4 {
		t.Fatalf("resolveSealedWorkers(4, 16) = %d, want 4", got)
	}
	if got := resolveSealedWorkers(200, 128); got != maxSealedVerifyWorkers {
		t.Fatalf("resolveSealedWorkers(200, 128) = %d, want %d", got, maxSealedVerifyWorkers)
	}

	if err := runParallelOrdered(0, 4, func(i int) error { return errors.New("unexpected") }); err != nil {
		t.Fatalf("n=0 returned %v", err)
	}

	// Sequential mode stops at first failing index without executing later ones.
	var seqVisited atomic.Int64
	errSeq := errors.New("seq-idx-2")
	gotSeq := runParallelOrdered(6, 1, func(i int) error {
		seqVisited.Add(1)
		if i == 2 {
			return errSeq
		}
		return nil
	})
	if !errors.Is(gotSeq, errSeq) || seqVisited.Load() != 3 {
		t.Fatalf("sequential runParallelOrdered: err=%v visited=%d", gotSeq, seqVisited.Load())
	}

	// Parallel mode returns the lowest-index error even when a higher index fails much sooner.
	errIdx2 := errors.New("err-idx-2")
	errIdx4 := errors.New("err-idx-4")
	errIdx9 := errors.New("err-idx-9")
	for iter := 0; iter < 5; iter++ {
		err := runParallelOrdered(16, 8, func(i int) error {
			switch i {
			case 2:
				time.Sleep(20 * time.Millisecond)
				return errIdx2
			case 4:
				time.Sleep(8 * time.Millisecond)
				return errIdx4
			case 9:
				return errIdx9
			default:
				return nil
			}
		})
		if !errors.Is(err, errIdx2) {
			t.Fatalf("iter %d: got %v, want %v (lowest failing index)", iter, err, errIdx2)
		}
	}
}

type multiVoterSealedHarness struct {
	spec     AccordSpec
	tallyKey *SealedTallyKey
	tally    accordActor
	voters   []accordActor
}

func newAccordActorTB(tb testing.TB) accordActor {
	tb.Helper()
	id, err := NewIdentity()
	if err != nil {
		tb.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		tb.Fatalf("Public: %v", err)
	}
	return accordActor{id: id, pub: pub}
}

func newMultiVoterSealedHarness(tb testing.TB, bits, numVoters int, singleChoice bool) multiVoterSealedHarness {
	tb.Helper()
	var key *SealedTallyKey
	if bits == he.DefaultPaillierBits {
		key = sharedTestSealedTallyKey(tb)
	} else {
		var err error
		key, err = NewSealedTallyKey(bits)
		if err != nil {
			tb.Fatalf("NewSealedTallyKey(%d): %v", bits, err)
		}
	}
	tally := newAccordActorTB(tb)
	voters := make([]accordActor, numVoters)
	participants := make([]Public, 0, numVoters+1)
	roles := make([]AccordRoleGrant, 0, numVoters+1)

	const scope = "release/sealed-parallel"
	for i := 0; i < numVoters; i++ {
		v := newAccordActorTB(tb)
		voters[i] = v
		participants = append(participants, v.pub)
		var domainRoles []string
		perms := []AccordPermission{AccordPermitVote}
		if i%3 == 0 {
			domainRoles = []string{"sre"}
		}
		if i == 0 {
			domainRoles = append(domainRoles, "safety")
			perms = append(perms, AccordPermitVeto)
		}
		roles = append(roles, AccordRoleGrant{
			ID:              fmt.Sprintf("voter-%02d", i),
			Actor:           v.pub.ID(),
			Scope:           scope,
			DomainRoles:     domainRoles,
			Permissions:     perms,
			Weight:          uint64(1 + (i % 3)),
			ExpiresAtHeight: uint64(numVoters + 20),
			LimitsHash:      Hash(fmt.Sprintf("limits-%02d", i)),
		})
	}
	participants = append(participants, tally.pub)
	roles = append(roles, AccordRoleGrant{
		ID:              "tally-resolve",
		Actor:           tally.pub.ID(),
		Scope:           scope,
		Permissions:     []AccordPermission{AccordPermitResolve},
		ExpiresAtHeight: uint64(numVoters + 30),
		LimitsHash:      Hash("tally-limits"),
	})

	mode := BallotApproval
	if singleChoice {
		mode = BallotSingleChoice
	}
	spec := AccordSpec{
		Version:      AccordVersion,
		Nonce:        fmt.Sprintf("sealed-parallel-%d-%d", bits, numVoters),
		Purpose:      "Multi-voter sealed Paillier parallel verification test",
		Scope:        scope,
		PolicyHash:   Hash("policy-sealed-parallel"),
		Participants: participants,
		Roles:        roles,
		Options: []AccordOption{
			{
				ID: "opt-alpha", Title: "Alpha rollout", Priority: 1,
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("act-alpha")},
			},
			{
				ID: "opt-beta", Title: "Beta canary", Priority: 2,
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash("act-beta")},
			},
			{
				ID: "opt-gamma", Title: "Gamma remediate", Priority: 3,
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "remediate", ActionHash: Hash("act-gamma")},
			},
		},
		VoteByHeight:    uint64(numVoters + 10),
		ResolveByHeight: uint64(numVoters + 30),
		Rules: DecisionRules{
			BallotMode:                 mode,
			BallotPrivacy:              BallotPrivacySealedPaillier,
			MinParticipationCount:      1,
			MinParticipationWeight:     1,
			MinApprovalCount:           1,
			MinApprovalWeight:          1,
			MandatoryRoles:             []RoleRequirement{{Role: "sre", MinApprovals: 1, MinWeight: 1}},
			Veto:                       VetoPolicy{Mode: VetoOverridable, MaxVetoesPerActor: 1, OverrideWeight: 2, AllowedDomainRoles: []string{"safety"}},
			TieBreak:                   TieBreakLowestPriority,
			RequireIndependentResolver: true,
		},
		SealedTally: &SealedTallyConfig{
			PublicKey:      key.PublicKey(),
			TallyAuthority: tally.pub.ID(),
		},
		MaxEvents: uint32(numVoters + 16),
	}
	return multiVoterSealedHarness{spec: spec, tallyKey: key, tally: tally, voters: voters}
}

func (h multiVoterSealedHarness) buildSealedBundle(tb testing.TB, includeResolve bool) (AccordBundle, AccordBundle, string) {
	tb.Helper()
	aid := h.spec.ID()
	ballots := make([]*SealedBallotPayload, len(h.voters))
	// Encrypt all voter ballots in parallel so 50-voter 3072-bit setup stays fast.
	if err := runParallelOrdered(len(h.voters), 0, func(i int) error {
		var choices map[string]BallotPosition
		switch i % 3 {
		case 0:
			choices = map[string]BallotPosition{"opt-alpha": BallotApprove, "opt-beta": BallotDissent}
		case 1:
			choices = map[string]BallotPosition{"opt-alpha": BallotApprove}
		default:
			choices = map[string]BallotPosition{"opt-beta": BallotApprove, "opt-alpha": BallotDissent}
		}
		sb, err := EncryptSealedBallot(h.spec, aid, h.voters[i].pub.ID(), choices, Hash(fmt.Sprintf("rat-%02d", i)))
		if err != nil {
			return err
		}
		ballots[i] = sb
		return nil
	}); err != nil {
		tb.Fatalf("EncryptSealedBallot setup: %v", err)
	}

	// Chain signed vote events directly (exact same receipt hashes as Accord.Apply).
	events := make([]AccordEvent, 0, len(h.voters)+1)
	head := aid
	for i, v := range h.voters {
		height := uint64(i + 2)
		cmd := AccordCommand{
			RequestID: fmt.Sprintf("vote-%02d", i),
			AccordID:  aid,
			Head:      head,
			Actor:     v.pub.ID(),
			GrantID:   fmt.Sprintf("voter-%02d", i),
			Scope:     h.spec.Scope,
			Action:    "vote",
			Height:    height,
			Vote:      &VotePayload{Sealed: ballots[i]},
		}
		sig, err := SignAccordCommand(v.id, cmd)
		if err != nil {
			tb.Fatalf("SignAccordCommand(vote-%02d): %v", i, err)
		}
		rcpt := accordReceiptHash(aid, cmd, sig)
		events = append(events, AccordEvent{Command: cmd, Signature: sig, ReceiptHash: rcpt})
		head = rcpt
	}

	voteOnly := AccordBundle{Spec: cloneAccordSpec(h.spec), Events: cloneAccordEvents(events)}
	if !includeResolve {
		return voteOnly, AccordBundle{}, head
	}

	proof, err := h.tallyKey.TallyAccord(voteOnly)
	if err != nil {
		tb.Fatalf("TallyAccord: %v", err)
	}
	resHeight := h.spec.VoteByHeight
	resCmd := AccordCommand{
		RequestID: "resolve-final",
		AccordID:  aid,
		Head:      head,
		Actor:     h.tally.pub.ID(),
		GrantID:   "tally-resolve",
		Scope:     h.spec.Scope,
		Action:    "resolve",
		Height:    resHeight,
		Resolve:   &ResolvePayload{ReasonHash: Hash("sealed-parallel-resolve"), SealedTally: proof},
	}
	resSig, err := SignAccordCommand(h.tally.id, resCmd)
	if err != nil {
		tb.Fatalf("SignAccordCommand(resolve): %v", err)
	}
	resRcpt := accordReceiptHash(aid, resCmd, resSig)
	events = append(events, AccordEvent{Command: resCmd, Signature: resSig, ReceiptHash: resRcpt})
	full := AccordBundle{Spec: cloneAccordSpec(h.spec), Events: events}
	return voteOnly, full, resRcpt
}

// resignSealedEvents rebuilds valid signatures, head links, and receipt hashes
// after mutating one or more event payloads so tests isolate proof/order errors
// from signature/head errors.
func resignSealedEvents(t *testing.T, spec AccordSpec, signers map[string]accordActor, events []AccordEvent) (AccordBundle, string) {
	t.Helper()
	aid := spec.ID()
	head := aid
	out := cloneAccordEvents(events)
	for i := range out {
		out[i].Command.Head = head
		actor, ok := signers[out[i].Command.Actor]
		if !ok {
			t.Fatalf("missing signer for %s", out[i].Command.Actor)
		}
		sig, err := SignAccordCommand(actor.id, out[i].Command)
		if err != nil {
			t.Fatalf("SignAccordCommand(%d): %v", i, err)
		}
		out[i].Signature = sig
		out[i].ReceiptHash = accordReceiptHash(aid, out[i].Command, sig)
		head = out[i].ReceiptHash
	}
	return AccordBundle{Spec: cloneAccordSpec(spec), Events: out}, head
}

func assertSameError(t *testing.T, label string, seqErr, parErr, wantErr error) {
	t.Helper()
	if seqErr == nil || parErr == nil {
		t.Fatalf("%s: expected non-nil errors, got seq=%v par=%v", label, seqErr, parErr)
	}
	if wantErr != nil && (!errors.Is(seqErr, wantErr) || !errors.Is(parErr, wantErr)) {
		t.Fatalf("%s: got seq=%v par=%v, want %v", label, seqErr, parErr, wantErr)
	}
	if seqErr.Error() != parErr.Error() {
		t.Fatalf("%s: error mismatch between sequential and parallel: seq=%q par=%q", label, seqErr.Error(), parErr.Error())
	}
}

func TestSealedAccordParallelDeterministicErrorOrdering(t *testing.T) {
	t.Parallel()
	h := newMultiVoterSealedHarness(t, he.DefaultPaillierBits, 2, true)
	h.spec.Options = h.spec.Options[:2]
	voteOnly, full, finalHead := h.buildSealedBundle(t, true)
	aid := h.spec.ID()

	signers := make(map[string]accordActor, len(h.voters)+1)
	for _, v := range h.voters {
		signers[v.pub.ID()] = v
	}
	signers[h.tally.pub.ID()] = h.tally

	// Clean parity between sequential (workers=1) and parallel (default) verification & tallying.
	seqAcc, err := replayAccordBundleWithWorkers(full, aid, finalHead, 1)
	if err != nil {
		t.Fatalf("sequential replayAccordBundle: %v", err)
	}
	parView, err := VerifyAccordBundle(full, aid, finalHead)
	if err != nil {
		t.Fatalf("parallel VerifyAccordBundle: %v", err)
	}
	if seqAcc.View().Outcome.Hash() != parView.Outcome.Hash() {
		t.Fatalf("outcome hash mismatch: seq=%s par=%s", seqAcc.View().Outcome.Hash(), parView.Outcome.Hash())
	}
	seqTally, err := h.tallyKey.tallyAccordWithWorkers(voteOnly, 1)
	if err != nil {
		t.Fatalf("sequential TallyAccord: %v", err)
	}
	parTally := full.Events[len(full.Events)-1].Command.Resolve.SealedTally
	for i := range seqTally.Options {
		so, po := seqTally.Options[i], parTally.Options[i]
		if so.OptionID != po.OptionID || so.ApproveCount != po.ApproveCount || so.ApproveWeight != po.ApproveWeight ||
			so.DissentCount != po.DissentCount || so.DissentWeight != po.DissentWeight {
			t.Fatalf("tally mismatch on option %d: seq=%+v par=%+v", i, so, po)
		}
	}

	t.Run("earlier_evidence_error_beats_later_spec_error", func(t *testing.T) {
		t.Parallel()
		evs := cloneAccordEvents(voteOnly.Events)
		// Ballot 0: corrupt ApproveProof -> ErrAccordEvidence.
		evs[0].Command.Vote.Sealed.Options[0].ApproveProof[len(evs[0].Command.Vote.Sealed.Options[0].ApproveProof)-2] ^= 0xff
		// Ballot 1: unexpected DissentRandomness (no prior veto) -> ErrAccordSpec.
		evs[1].Command.Vote.Sealed.Options[0].DissentRandomness = []byte{1, 2, 3}
		b, head := resignSealedEvents(t, h.spec, signers, evs)

		_, seqErr := replayAccordBundleWithWorkers(b, aid, head, 1)
		_, parErr := VerifyAccordBundle(b, aid, head)
		assertSameError(t, "evidence_before_spec", seqErr, parErr, ErrAccordEvidence)
	})

	t.Run("earlier_spec_error_beats_later_evidence_error", func(t *testing.T) {
		t.Parallel()
		evs := cloneAccordEvents(voteOnly.Events)
		// Ballot 0: unexpected DissentRandomness -> ErrAccordSpec.
		evs[0].Command.Vote.Sealed.Options[1].DissentRandomness = []byte{7, 8, 9}
		// Ballot 1: corrupt ApproveProof -> ErrAccordEvidence.
		evs[1].Command.Vote.Sealed.Options[0].ApproveProof[len(evs[1].Command.Vote.Sealed.Options[0].ApproveProof)-2] ^= 0xff
		b, head := resignSealedEvents(t, h.spec, signers, evs)

		_, seqErr := replayAccordBundleWithWorkers(b, aid, head, 1)
		_, parErr := VerifyAccordBundle(b, aid, head)
		assertSameError(t, "spec_before_evidence", seqErr, parErr, ErrAccordSpec)
	})

	t.Run("earlier_proof_error_beats_later_bad_signature", func(t *testing.T) {
		t.Parallel()
		evs := cloneAccordEvents(voteOnly.Events)
		// Ballot 0: corrupt DissentProof -> ErrAccordEvidence.
		evs[0].Command.Vote.Sealed.Options[1].DissentProof[len(evs[0].Command.Vote.Sealed.Options[1].DissentProof)-2] ^= 0xff
		b, head := resignSealedEvents(t, h.spec, signers, evs)
		// Corrupt signature on Ballot 1 AFTER re-signing!
		b.Events[1].Signature[0] ^= 0x80

		_, seqErr := replayAccordBundleWithWorkers(b, aid, head, 1)
		_, parErr := VerifyAccordBundle(b, aid, head)
		assertSameError(t, "proof_before_sig", seqErr, parErr, ErrAccordEvidence)
	})

	t.Run("ballot_proof_error_beats_own_corrupt_receipt_hash", func(t *testing.T) {
		t.Parallel()
		evs := cloneAccordEvents(voteOnly.Events)
		evs[1].Command.Vote.Sealed.Options[0].ExclusiveProof[len(evs[1].Command.Vote.Sealed.Options[0].ExclusiveProof)-2] ^= 0xff
		b, head := resignSealedEvents(t, h.spec, signers, evs)
		b.Events[1].ReceiptHash = Hash("tampered-receipt")

		_, seqErr := replayAccordBundleWithWorkers(b, aid, head, 1)
		_, parErr := VerifyAccordBundle(b, aid, head)
		assertSameError(t, "proof_before_receipt", seqErr, parErr, ErrAccordEvidence)
	})

	t.Run("single_ballot_per_option_error_ordering", func(t *testing.T) {
		t.Parallel()
		a1, err := NewAccord(h.spec)
		if err != nil {
			t.Fatal(err)
		}
		// Option 0 bad ApproveProof (ErrAccordEvidence) + Option 1 unexpected DissentRandomness (ErrAccordSpec) -> ErrAccordEvidence.
		b1 := cloneSealedBallotPayload(voteOnly.Events[0].Command.Vote.Sealed)
		b1.Options[0].ApproveProof[len(b1.Options[0].ApproveProof)-2] ^= 0xff
		b1.Options[1].DissentRandomness = []byte{4, 5, 6}
		cmd1 := a1.Prepare(h.voters[0].pub.ID(), "voter-00", h.spec.Scope, "vote", "ord-1", 2)
		cmd1.Vote = &VotePayload{Sealed: b1}
		sig1, err := SignAccordCommand(h.voters[0].id, cmd1)
		if err != nil {
			t.Fatal(err)
		}
		_, seqErr := a1.applyWithOptions(cmd1, sig1, 2, 1, nil)
		_, parErr := a1.Apply(cmd1, sig1, 2)
		assertSameError(t, "opt0_evidence_opt1_spec", seqErr, parErr, ErrAccordEvidence)

		// Option 0 unexpected DissentRandomness (ErrAccordSpec) + Option 1 bad ApproveProof (ErrAccordEvidence) -> ErrAccordSpec.
		b2 := cloneSealedBallotPayload(voteOnly.Events[0].Command.Vote.Sealed)
		b2.Options[0].DissentRandomness = []byte{4, 5, 6}
		b2.Options[1].ApproveProof[len(b2.Options[1].ApproveProof)-2] ^= 0xff
		cmd2 := a1.Prepare(h.voters[0].pub.ID(), "voter-00", h.spec.Scope, "vote", "ord-2", 2)
		cmd2.Vote = &VotePayload{Sealed: b2}
		sig2, err := SignAccordCommand(h.voters[0].id, cmd2)
		if err != nil {
			t.Fatal(err)
		}
		_, seqErr2 := a1.applyWithOptions(cmd2, sig2, 2, 1, nil)
		_, parErr2 := a1.Apply(cmd2, sig2, 2)
		assertSameError(t, "opt0_spec_opt1_evidence", seqErr2, parErr2, ErrAccordSpec)
	})

	t.Run("tampered_gmr_tally_proof_and_tally_accord_rejection", func(t *testing.T) {
		t.Parallel()
		evs := cloneAccordEvents(full.Events)
		resEv := &evs[len(evs)-1]
		resEv.Command.Resolve.SealedTally.Options[1].RoleTallies[0].ApproveCountProof[2] ^= 0xff
		b, head := resignSealedEvents(t, h.spec, signers, evs)

		_, seqErr := replayAccordBundleWithWorkers(b, aid, head, 1)
		_, parErr := VerifyAccordBundle(b, aid, head)
		assertSameError(t, "tampered_gmr_role_tally", seqErr, parErr, ErrAccordEvidence)

		// TallyAccord on tampered ballot bundle rejects identically in seq and parallel.
		badVoteEvs := cloneAccordEvents(voteOnly.Events)
		badVoteEvs[1].Command.Vote.Sealed.SingleChoiceProof[2] ^= 0xff
		badVoteBundle, _ := resignSealedEvents(t, h.spec, signers, badVoteEvs)
		_, seqTErr := h.tallyKey.tallyAccordWithWorkers(badVoteBundle, 1)
		_, parTErr := h.tallyKey.TallyAccord(badVoteBundle)
		assertSameError(t, "tally_accord_tampered_single_choice", seqTErr, parTErr, ErrAccordEvidence)
	})

	t.Run("veto_after_vote_bad_opening_beats_later_bad_ballot", func(t *testing.T) {
		t.Parallel()
		// Build a 3-event sequence: voter 0 votes (dissent on opt-beta), voter 0 vetoes opt-beta with wrong opening, voter 1 votes with bad proof.
		evs := cloneAccordEvents(voteOnly.Events[:2])
		vetoCmd := AccordCommand{
			RequestID: "veto-bad-open",
			AccordID:  aid,
			Actor:     h.voters[0].pub.ID(),
			GrantID:   "voter-00",
			Scope:     h.spec.Scope,
			Action:    "veto",
			Height:    3,
			Veto: &VetoPayload{
				OptionID:          "opt-beta",
				ReasonHash:        Hash("veto-reason"),
				DissentRandomness: []byte{1, 2, 3, 4},
			},
		}
		evs[1].Command.Height = 4
		evs[1].Command.Vote.Sealed.Options[0].ApproveProof[2] ^= 0xff
		combined := []AccordEvent{evs[0], {Command: vetoCmd}, evs[1]}
		b, head := resignSealedEvents(t, h.spec, signers, combined)

		_, seqErr := replayAccordBundleWithWorkers(b, aid, head, 1)
		_, parErr := VerifyAccordBundle(b, aid, head)
		assertSameError(t, "veto_opening_before_later_ballot", seqErr, parErr, ErrAccordEquivocation)
	})
}

func TestSealedAccordParallel20VotersParityAndRace(t *testing.T) {
	t.Parallel()
	h := newMultiVoterSealedHarness(t, he.DefaultPaillierBits, 20, false)
	h.spec.Options = h.spec.Options[:1]
	aid := h.spec.ID()
	ballots := make([]*SealedBallotPayload, len(h.voters))
	if err := runParallelOrdered(len(h.voters), 0, func(i int) error {
		pos := BallotApprove
		if i%5 == 0 {
			pos = BallotDissent
		}
		sb, err := EncryptSealedBallot(h.spec, aid, h.voters[i].pub.ID(), map[string]BallotPosition{"opt-alpha": pos}, Hash(fmt.Sprintf("p20-rat-%02d", i)))
		if err != nil {
			return err
		}
		ballots[i] = sb
		return nil
	}); err != nil {
		t.Fatalf("EncryptSealedBallot setup: %v", err)
	}
	events := make([]AccordEvent, 0, len(h.voters)+1)
	head := aid
	for i, v := range h.voters {
		cmd := AccordCommand{
			RequestID: fmt.Sprintf("p20-vote-%02d", i),
			AccordID:  aid,
			Head:      head,
			Actor:     v.pub.ID(),
			GrantID:   fmt.Sprintf("voter-%02d", i),
			Scope:     h.spec.Scope,
			Action:    "vote",
			Height:    uint64(i + 2),
			Vote:      &VotePayload{Sealed: ballots[i]},
		}
		sig, err := SignAccordCommand(v.id, cmd)
		if err != nil {
			t.Fatalf("SignAccordCommand(%d): %v", i, err)
		}
		rcpt := accordReceiptHash(aid, cmd, sig)
		events = append(events, AccordEvent{Command: cmd, Signature: sig, ReceiptHash: rcpt})
		head = rcpt
	}
	voteOnly := AccordBundle{Spec: cloneAccordSpec(h.spec), Events: cloneAccordEvents(events)}
	proof, err := h.tallyKey.TallyAccord(voteOnly)
	if err != nil {
		t.Fatalf("TallyAccord setup: %v", err)
	}
	resCmd := AccordCommand{
		RequestID: "p20-resolve",
		AccordID:  aid,
		Head:      head,
		Actor:     h.tally.pub.ID(),
		GrantID:   "tally-resolve",
		Scope:     h.spec.Scope,
		Action:    "resolve",
		Height:    h.spec.VoteByHeight,
		Resolve:   &ResolvePayload{ReasonHash: Hash("p20-resolve"), SealedTally: proof},
	}
	resSig, err := SignAccordCommand(h.tally.id, resCmd)
	if err != nil {
		t.Fatalf("SignAccordCommand(resolve): %v", err)
	}
	finalHead := accordReceiptHash(aid, resCmd, resSig)
	events = append(events, AccordEvent{Command: resCmd, Signature: resSig, ReceiptHash: finalHead})
	full := AccordBundle{Spec: cloneAccordSpec(h.spec), Events: events}

	// Verify chunked parallel homomorphic aggregation matches sequential byte-for-byte.
	aSeq, err := replayAccordBundleWithWorkers(voteOnly, aid, voteOnly.Events[len(voteOnly.Events)-1].ReceiptHash, 0)
	if err != nil {
		t.Fatalf("replay voteOnly: %v", err)
	}
	pub, err := aSeq.sealedPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	seqAggs, err := computeSealedAggregatesWithPub(aSeq.spec, aSeq.view, pub, 1)
	if err != nil {
		t.Fatalf("computeSealedAggregates seq: %v", err)
	}
	parAggs, err := computeSealedAggregatesWithPub(aSeq.spec, aSeq.view, pub, 8)
	if err != nil {
		t.Fatalf("computeSealedAggregates par: %v", err)
	}
	for i := range seqAggs {
		if !bytes.Equal(seqAggs[i].approveCountCT, parAggs[i].approveCountCT) ||
			!bytes.Equal(seqAggs[i].approveWeightCT, parAggs[i].approveWeightCT) ||
			!bytes.Equal(seqAggs[i].dissentCountCT, parAggs[i].dissentCountCT) ||
			!bytes.Equal(seqAggs[i].dissentWeightCT, parAggs[i].dissentWeightCT) {
			t.Fatalf("aggregate ciphertext mismatch on option %d", i)
		}
		for _, req := range seqAggs[i].requiredRoles {
			if !bytes.Equal(seqAggs[i].roleCountCT[req.Role], parAggs[i].roleCountCT[req.Role]) ||
				!bytes.Equal(seqAggs[i].roleWeightCT[req.Role], parAggs[i].roleWeightCT[req.Role]) {
				t.Fatalf("role aggregate mismatch on option %d role %s", i, req.Role)
			}
		}
	}

	// Concurrent VerifyAccordBundle and TallyAccord under -race.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		v, err := VerifyAccordBundle(full, aid, finalHead)
		if err != nil {
			t.Errorf("concurrent VerifyAccordBundle: %v", err)
			return
		}
		if v.Phase != AccordPhaseDecided || v.Outcome == nil || v.Outcome.ParticipatingCount != 20 {
			t.Errorf("concurrent VerifyAccordBundle unexpected outcome: %+v", v.Outcome)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := h.tallyKey.TallyAccord(voteOnly); err != nil {
			t.Errorf("concurrent TallyAccord: %v", err)
		}
	}()
	wg.Wait()
}

func BenchmarkVerifySealedAccord50Voters(b *testing.B) {
	h := newMultiVoterSealedHarness(b, he.DefaultPaillierBits, 50, false)
	// Use 1 option + 1 mandatory role (50 ballots = 150 3072-bit CDS94 proofs +
	// 6 GMR tally proofs) so all 4 sub-benchmarks complete well within default go test timeout.
	h.spec.Options = h.spec.Options[:1]
	aid := h.spec.ID()
	ballots := make([]*SealedBallotPayload, len(h.voters))
	if err := runParallelOrdered(len(h.voters), 0, func(i int) error {
		pos := BallotApprove
		if i%5 == 0 {
			pos = BallotDissent
		}
		sb, err := EncryptSealedBallot(h.spec, aid, h.voters[i].pub.ID(), map[string]BallotPosition{"opt-alpha": pos}, Hash(fmt.Sprintf("bench-rat-%02d", i)))
		if err != nil {
			return err
		}
		ballots[i] = sb
		return nil
	}); err != nil {
		b.Fatalf("EncryptSealedBallot setup: %v", err)
	}
	events := make([]AccordEvent, 0, len(h.voters)+1)
	head := aid
	for i, v := range h.voters {
		cmd := AccordCommand{
			RequestID: fmt.Sprintf("bench-vote-%02d", i),
			AccordID:  aid,
			Head:      head,
			Actor:     v.pub.ID(),
			GrantID:   fmt.Sprintf("voter-%02d", i),
			Scope:     h.spec.Scope,
			Action:    "vote",
			Height:    uint64(i + 2),
			Vote:      &VotePayload{Sealed: ballots[i]},
		}
		sig, err := SignAccordCommand(v.id, cmd)
		if err != nil {
			b.Fatalf("SignAccordCommand(%d): %v", i, err)
		}
		rcpt := accordReceiptHash(aid, cmd, sig)
		events = append(events, AccordEvent{Command: cmd, Signature: sig, ReceiptHash: rcpt})
		head = rcpt
	}
	voteOnly := AccordBundle{Spec: cloneAccordSpec(h.spec), Events: cloneAccordEvents(events)}
	proof, err := h.tallyKey.TallyAccord(voteOnly)
	if err != nil {
		b.Fatalf("TallyAccord setup: %v", err)
	}
	resCmd := AccordCommand{
		RequestID: "bench-resolve",
		AccordID:  aid,
		Head:      head,
		Actor:     h.tally.pub.ID(),
		GrantID:   "tally-resolve",
		Scope:     h.spec.Scope,
		Action:    "resolve",
		Height:    h.spec.VoteByHeight,
		Resolve:   &ResolvePayload{ReasonHash: Hash("bench-resolve"), SealedTally: proof},
	}
	resSig, err := SignAccordCommand(h.tally.id, resCmd)
	if err != nil {
		b.Fatalf("SignAccordCommand(resolve): %v", err)
	}
	finalHead := accordReceiptHash(aid, resCmd, resSig)
	events = append(events, AccordEvent{Command: resCmd, Signature: resSig, ReceiptHash: finalHead})
	full := AccordBundle{Spec: cloneAccordSpec(h.spec), Events: events}

	b.Run("VerifyAccordBundle_Parallel", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			v, err := VerifyAccordBundle(full, aid, finalHead)
			if err != nil {
				b.Fatalf("VerifyAccordBundle: %v", err)
			}
			if v.Outcome == nil || v.Outcome.ParticipatingCount != 50 {
				b.Fatalf("unexpected outcome: %+v", v.Outcome)
			}
		}
	})

	b.Run("VerifyAccordBundle_SingleCore", func(b *testing.B) {
		prev := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(prev)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			a, err := replayAccordBundleWithWorkers(full, aid, finalHead, 1)
			if err != nil {
				b.Fatalf("replayAccordBundleWithWorkers(1): %v", err)
			}
			if v := a.View(); v.Outcome == nil || v.Outcome.ParticipatingCount != 50 {
				b.Fatalf("unexpected outcome: %+v", v.Outcome)
			}
		}
	})

	b.Run("TallyAccord_Parallel", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p, err := h.tallyKey.TallyAccord(voteOnly)
			if err != nil {
				b.Fatalf("TallyAccord: %v", err)
			}
			if len(p.Options) != 1 {
				b.Fatalf("unexpected tally options: %d", len(p.Options))
			}
		}
	})

	b.Run("TallyAccord_SingleCore", func(b *testing.B) {
		prev := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(prev)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p, err := h.tallyKey.tallyAccordWithWorkers(voteOnly, 1)
			if err != nil {
				b.Fatalf("tallyAccordWithWorkers(1): %v", err)
			}
			if len(p.Options) != 1 {
				b.Fatalf("unexpected tally options: %d", len(p.Options))
			}
		}
	})
}

func TestSealedAccordBinaryCDS94AndLegacyJSONCompat(t *testing.T) {
	t.Parallel()
	sharedKey := sharedTestSealedTallyKey(t)
	sf := newSealedAccordFixture(t, sharedKey)
	sf.fx.spec.Options = sf.fx.spec.Options[:2]
	sf.fx.spec.Rules.BallotMode = BallotSingleChoice
	pub, err := he.FromPublic(sharedKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "sealed-compat")
	key := bytes.Repeat([]byte{0x61}, 32)
	store, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(sf.fx.spec)
	if err != nil {
		t.Fatal(err)
	}

	// Voter 1 (release) casts a default binary CDS94 sealed ballot.
	binBallot, err := EncryptSealedBallot(sf.fx.spec, id, sf.fx.release.pub.ID(), map[string]BallotPosition{"canary-rollout": BallotApprove}, Hash("bin-r1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(binBallot.Options) == 0 || binBallot.Options[0].ApproveProof[0] == '{' {
		t.Fatalf("expected binary CDS94 proof header, got %q", binBallot.Options[0].ApproveProof[:min(len(binBallot.Options[0].ApproveProof), 8)])
	}
	cmd1, err := store.Prepare(id, sf.fx.release.pub.ID(), "release-vote", sf.fx.spec.Scope, "vote", "bin-v1", 2)
	if err != nil {
		t.Fatal(err)
	}
	cmd1.Vote = &VotePayload{Sealed: binBallot}
	sig1, err := SignAccordCommand(sf.fx.release.id, cmd1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(id, cmd1, sig1, 2); err != nil {
		t.Fatalf("Apply(binary CDS94): %v", err)
	}

	// Voter 2 (sre) casts a legacy JSON-encoded CDS94 sealed ballot constructed via ProveBitJSON.
	opts := make([]AccordOption, len(sf.fx.spec.Options))
	copy(opts, sf.fx.spec.Options)
	slices.SortFunc(opts, func(a, b AccordOption) int { return strings.Compare(a.ID, b.ID) })
	legacyOpts := make([]SealedOptionBallot, len(opts))
	prodCT := []byte{1}
	prodR := big.NewInt(1)
	for i, opt := range opts {
		appBit := 0
		if opt.ID == "canary-rollout" {
			appBit = 1
		}
		appCT, appR, err := pub.EncryptBitWithR(appBit)
		if err != nil {
			t.Fatal(err)
		}
		appProof, err := pub.ProveBitJSON(new(big.Int).SetBytes(appCT), appR, appBit, sealedProofDomain(id, sf.fx.sre.pub.ID(), opt.ID, sealedSlotApprove))
		if err != nil {
			t.Fatal(err)
		}
		disCT, disR, err := pub.EncryptBitWithR(0)
		if err != nil {
			t.Fatal(err)
		}
		disProof, err := pub.ProveBitJSON(new(big.Int).SetBytes(disCT), disR, 0, sealedProofDomain(id, sf.fx.sre.pub.ID(), opt.ID, sealedSlotDissent))
		if err != nil {
			t.Fatal(err)
		}
		exclCT, err := pub.Add(appCT, disCT)
		if err != nil {
			t.Fatal(err)
		}
		exclProof, err := pub.ProveBitJSON(new(big.Int).SetBytes(exclCT), pub.MulUnits(appR, disR), appBit, sealedProofDomain(id, sf.fx.sre.pub.ID(), opt.ID, sealedSlotExclusive))
		if err != nil {
			t.Fatal(err)
		}
		prodCT, err = pub.Add(prodCT, appCT)
		if err != nil {
			t.Fatal(err)
		}
		prodR = pub.MulUnits(prodR, appR)
		legacyOpts[i] = SealedOptionBallot{
			OptionID: opt.ID, ApproveCT: appCT, ApproveProof: appProof,
			DissentCT: disCT, DissentProof: disProof, ExclusiveProof: exclProof,
		}
	}
	scProof, err := pub.ProveBitJSON(new(big.Int).SetBytes(prodCT), prodR, 1, sealedProofDomain(id, sf.fx.sre.pub.ID(), "", sealedSlotSingleChoice))
	if err != nil {
		t.Fatal(err)
	}
	if legacyOpts[0].ApproveProof[0] != '{' || scProof[0] != '{' {
		t.Fatal("expected legacy JSON CDS94 proofs")
	}
	legacyBallot := &SealedBallotPayload{
		Options: legacyOpts, SingleChoiceProof: scProof, RationaleHash: Hash("json-r2"),
	}
	cmd2, err := store.Prepare(id, sf.fx.sre.pub.ID(), "sre-vote", sf.fx.spec.Scope, "vote", "json-v2", 3)
	if err != nil {
		t.Fatal(err)
	}
	cmd2.Vote = &VotePayload{Sealed: legacyBallot}
	sig2, err := SignAccordCommand(sf.fx.sre.id, cmd2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(id, cmd2, sig2, 3); err != nil {
		t.Fatalf("Apply(legacy JSON CDS94): %v", err)
	}

	// Voter 3 (safety) casts binary CDS94 ballot so quorum + mandatory roles pass.
	binBallot3, err := EncryptSealedBallot(sf.fx.spec, id, sf.fx.safety.pub.ID(), map[string]BallotPosition{"canary-rollout": BallotApprove}, Hash("bin-r3"))
	if err != nil {
		t.Fatal(err)
	}
	cmd3, err := store.Prepare(id, sf.fx.safety.pub.ID(), "safety-vote", sf.fx.spec.Scope, "vote", "bin-v3", 4)
	if err != nil {
		t.Fatal(err)
	}
	cmd3.Vote = &VotePayload{Sealed: binBallot3}
	sig3, err := SignAccordCommand(sf.fx.safety.id, cmd3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Apply(id, cmd3, sig3, 4); err != nil {
		t.Fatalf("Apply(binary CDS94 #3): %v", err)
	}

	// Compare serialized sizes of binary vs legacy JSON sealed vote commands!
	rawBinVote, _ := json.Marshal(cmd1)
	rawJSONVote, _ := json.Marshal(cmd2)
	ratio := float64(len(rawJSONVote)) / float64(len(rawBinVote))
	t.Logf("3-option sealed vote command: binary=%d bytes, legacy_json=%d bytes, reduction=%.2fx", len(rawBinVote), len(rawJSONVote), ratio)
	if ratio < 2.5 {
		t.Fatalf("sealed vote command size reduction %.2fx < 2.5x", ratio)
	}

	// Tally, resolve, cold-reopen snapshot load, and full offline VerifyAccordBundle must all succeed!
	preBundle, err := store.Export(id)
	if err != nil {
		t.Fatal(err)
	}
	tallyProof, err := sharedKey.TallyAccord(preBundle)
	if err != nil {
		t.Fatalf("TallyAccord(mixed binary+JSON): %v", err)
	}
	resCmd, err := store.Prepare(id, sf.tally.pub.ID(), "tally-resolve", sf.fx.spec.Scope, "resolve", "mixed-res", 10)
	if err != nil {
		t.Fatal(err)
	}
	resCmd.Resolve = &ResolvePayload{ReasonHash: Hash("mixed-done"), SealedTally: tallyProof}
	resSig, err := SignAccordCommand(sf.tally.id, resCmd)
	if err != nil {
		t.Fatal(err)
	}
	finalHead, err := store.Apply(id, resCmd, resSig, 10)
	if err != nil {
		t.Fatalf("Apply(resolve): %v", err)
	}

	reopened, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := reopened.View(id)
	if err != nil {
		t.Fatalf("reopened View: %v", err)
	}
	if v.Phase != AccordPhaseDecided || v.Outcome == nil || v.Outcome.WinningOptionID != "canary-rollout" || v.Outcome.ParticipatingCount != 3 {
		t.Fatalf("unexpected mixed outcome: %+v", v.Outcome)
	}
	fullBundle, err := reopened.Export(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccordBundle(fullBundle, id, finalHead); err != nil {
		t.Fatalf("VerifyAccordBundle(mixed binary+JSON): %v", err)
	}
}
