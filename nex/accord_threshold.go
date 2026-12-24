package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v3/internal/he"
	"github.com/WillBeebe/nexum/v3/nex/internal/accordcore"
)

const (
	// Threshold Accord domain separators (strictly isolated from v2 single-authority sealed Accords).
	ThresholdBallotProofDomain    = "nexum/v3/accord/threshold-ballot-proof/v1\x00"
	ThresholdBallotSignDomain     = "nexum/v3/accord/threshold-ballot-sig/v1\x00"
	ThresholdAggregateHashDomain  = "nexum/v3/accord/threshold-aggregate/v1\x00"
	ThresholdPartialContextDomain = "nexum/v3/accord/threshold-partial-ctx/v1\x00"
	ThresholdPartialSignDomain    = "nexum/v3/accord/threshold-partial-sig/v1\x00"
	ThresholdTallyHashDomain      = "nexum/v3/accord/threshold-tally/v1\x00"

	thresholdBitORBinaryMagic  = "NXOR\x01"
	thresholdSlotApproveCount  = "approve_count"
	thresholdSlotApproveWeight = "approve_weight"
	thresholdSlotDissentCount  = "dissent_count"
	thresholdSlotDissentWeight = "dissent_weight"
)

var (
	ErrThresholdQuorum         = fmt.Errorf("nex: threshold tally quorum not met: %w", he.ErrInsufficientShares)
	ErrThresholdDuplicateShare = fmt.Errorf("nex: duplicate threshold partial decryption authority: %w", he.ErrDuplicateShareIndex)
	ErrThresholdPartialProof   = fmt.Errorf("nex: invalid threshold partial decryption proof: %w", he.ErrThresholdProof)
	ErrThresholdBallotProof    = fmt.Errorf("nex: invalid threshold voter NXOR01 CDS94 proof: %w", he.ErrBitProof)
)

// ThresholdAccordPhase is the lifecycle state of a ThresholdAccordSession.
type ThresholdAccordPhase string

const (
	ThresholdPhaseVoting    ThresholdAccordPhase = "voting"
	ThresholdPhaseTallying  ThresholdAccordPhase = "tallying"
	ThresholdPhaseFinalized ThresholdAccordPhase = "finalized"
)

// ThresholdAuthority binds a 1-based threshold Paillier share index to a
// distinct Ed25519 authority identity.
type ThresholdAuthority struct {
	Index  int    `json:"index"`
	Actor  string `json:"actor"`
	Public Public `json:"public"`
}

// ThresholdVoter binds an admitted voter's Ed25519 identity and voting weight.
type ThresholdVoter struct {
	Actor  string `json:"actor"`
	Public Public `json:"public"`
	Weight uint64 `json:"weight"`
}

// ThresholdAccordConfig fixes the immutable Accord identity, ballot rules,
// candidate options, admitted voters, threshold Paillier public key (holding
// zero private key material), and n Ed25519 tally authorities.
type ThresholdAccordConfig struct {
	AccordID    string                 `json:"accord_id"`
	BallotMode  BallotMode             `json:"ballot_mode"`
	Options     []string               `json:"options"`
	Voters      []ThresholdVoter       `json:"voters"`
	PublicKey   *he.ThresholdPublicKey `json:"public_key"`
	Authorities []ThresholdAuthority   `json:"authorities"`
}

// ThresholdKeyDistribution holds the output of setup-time trusted-dealer
// (t,n)-Threshold Paillier key generation: the shared public key, authority
// roster, and per-authority shares keyed by authority Actor ID. Callers should
// transfer each share to its respective authority via TakeShare and best-effort
// wipe any remaining local references via WipeShares (subject to Go math/big
// GC semantics) to achieve post-distribution zero single-host custody.
type ThresholdKeyDistribution struct {
	PublicKey   *he.ThresholdPublicKey
	Authorities []ThresholdAuthority
	Shares      map[string]*he.ThresholdKeyShare
}

// NewThresholdKeyDistribution runs trusted-dealer (threshold, len(authorities))-Threshold
// Paillier key generation (not interactive multi-party DKG) over a safe-prime
// modulus of length bits (0 defaults to he.DefaultThresholdPaillierBits = 3072;
// explicit values below he.MinThresholdPaillierBits = 3072 fail closed). The
// setup-time dealer generates and best-effort wipes master secret intermediates
// under Go math/big GC semantics, binds each share to a distinct Ed25519
// authority Public identity, and verifies every share against Feldman
// commitments before returning. Post-distribution, once shares are transferred
// via TakeShare and any remaining copies are wiped via WipeShares, no single
// host retains decryption custody.
func toThresholdAuthEntries(authorities []ThresholdAuthority) []accordcore.ThresholdAuthEntry {
	out := make([]accordcore.ThresholdAuthEntry, len(authorities))
	for i, a := range authorities {
		valid := a.Public.Validate() == nil
		pid := ""
		if valid {
			pid = a.Public.ID()
		}
		out[i] = accordcore.ThresholdAuthEntry{Index: int64(a.Index), Actor: a.Actor, PubId: pid, SigningHex: hex.EncodeToString(a.Public.Signing), PubValid: valid}
	}
	return out
}

func NewThresholdKeyDistribution(bits, threshold int, authorities []Public) (*ThresholdKeyDistribution, error) {
	n := len(authorities)
	roster := make([]ThresholdAuthority, n)
	for i, pub := range authorities {
		actor := ""
		if pub.Validate() == nil {
			actor = pub.ID()
		}
		roster[i] = ThresholdAuthority{Index: i + 1, Actor: actor, Public: cloneThresholdPublic(pub)}
	}
	if res, err := accordcore.TryValidateThresholdRoster(int64(threshold), int64(n), toThresholdAuthEntries(roster)); err != nil || !res.Ok {
		return nil, ErrAccordSpec
	}

	pk, shares, err := he.GenerateThresholdKey(he.ThresholdParams{
		Bits:      bits,
		Threshold: threshold,
		Total:     n,
	})
	if err != nil {
		return nil, err
	}

	shareMap := make(map[string]*he.ThresholdKeyShare, n)
	for i, auth := range roster {
		if err := he.VerifyKeyShare(pk, shares[i]); err != nil {
			for _, sh := range shares {
				sh.Wipe()
			}
			return nil, err
		}
		shareMap[auth.Actor] = shares[i]
	}

	return &ThresholdKeyDistribution{
		PublicKey:   pk,
		Authorities: roster,
		Shares:      shareMap,
	}, nil
}

// TakeShare detaches and removes the secret key share for actor from d.Shares
// so the distribution coordinator retains no copy after handoff.
func (d *ThresholdKeyDistribution) TakeShare(actor string) (*he.ThresholdKeyShare, bool) {
	if d == nil || d.Shares == nil {
		return nil, false
	}
	sh, ok := d.Shares[actor]
	if ok {
		delete(d.Shares, actor)
	}
	return sh, ok
}

// WipeShares performs a best-effort zeroing and removal of all shares still
// present in d.Shares (subject to Go math/big GC semantics).
func (d *ThresholdKeyDistribution) WipeShares() {
	if d == nil || d.Shares == nil {
		return
	}
	for actor, sh := range d.Shares {
		sh.Wipe()
		delete(d.Shares, actor)
	}
}

// ThresholdSealedBallot wraps a voter's Ed25519-signed SealedBallotPayload
// using Nexum's binary NXOR01 CDS94 zero-knowledge bit proofs.
type ThresholdSealedBallot struct {
	AccordID  string              `json:"accord_id"`
	Actor     string              `json:"actor"`
	Payload   SealedBallotPayload `json:"payload"`
	Signature []byte              `json:"signature"`
}

// ThresholdOptionAggregate holds the homomorphically aggregated ciphertexts for
// one candidate option across all recorded voter ballots.
type ThresholdOptionAggregate struct {
	OptionID        string `json:"option_id"`
	ApproveCountCT  []byte `json:"approve_count_ct"`
	ApproveWeightCT []byte `json:"approve_weight_ct"`
	DissentCountCT  []byte `json:"dissent_count_ct"`
	DissentWeightCT []byte `json:"dissent_weight_ct"`
}

// ThresholdTallySnapshot commits to the frozen homomorphic aggregates computed
// once voting closes and before threshold partial decryptions begin.
type ThresholdTallySnapshot struct {
	AccordID            string                     `json:"accord_id"`
	AggregateDigest     string                     `json:"aggregate_digest"`
	ParticipatingCount  uint64                     `json:"participating_count"`
	ParticipatingWeight uint64                     `json:"participating_weight"`
	Aggregates          []ThresholdOptionAggregate `json:"aggregates"`
}

// ThresholdOptionPartialShare carries one authority's verifiable partial
// decryption shares for all four homomorphic aggregate slots of one option.
type ThresholdOptionPartialShare struct {
	OptionID           string                   `json:"option_id"`
	ApproveCountShare  he.ThresholdPartialShare `json:"approve_count_share"`
	ApproveWeightShare he.ThresholdPartialShare `json:"approve_weight_share"`
	DissentCountShare  he.ThresholdPartialShare `json:"dissent_count_share"`
	DissentWeightShare he.ThresholdPartialShare `json:"dissent_weight_share"`
}

// ThresholdPartialDecryption is an Ed25519-authenticated bundle of one
// authority's Chaum-Pedersen verifiable partial decryptions over a frozen
// ThresholdTallySnapshot.
type ThresholdPartialDecryption struct {
	AccordID        string                        `json:"accord_id"`
	AggregateDigest string                        `json:"aggregate_digest"`
	AuthorityIndex  int                           `json:"authority_index"`
	AuthorityActor  string                        `json:"authority_actor"`
	Options         []ThresholdOptionPartialShare `json:"options"`
	Signature       []byte                        `json:"signature"`
}

// ThresholdOptionTally records the threshold-decrypted totals for one option.
type ThresholdOptionTally struct {
	OptionID      string `json:"option_id"`
	ApproveCount  uint64 `json:"approve_count"`
	ApproveWeight uint64 `json:"approve_weight"`
	DissentCount  uint64 `json:"dissent_count"`
	DissentWeight uint64 `json:"dissent_weight"`
}

// ThresholdAccordTally is a self-contained, zero-secret, offline-verifiable
// threshold tally proof bundle binding the Accord configuration, voter ballots
// with binary NXOR01 CDS94 proofs, homomorphic aggregates, >= t Ed25519-signed
// Chaum-Pedersen partial decryptions, and reconstructed plaintext tallies.
type ThresholdAccordTally struct {
	Config              ThresholdAccordConfig        `json:"config"`
	Ballots             []ThresholdSealedBallot      `json:"ballots"`
	Aggregates          []ThresholdOptionAggregate   `json:"aggregates"`
	AggregateDigest     string                       `json:"aggregate_digest"`
	PartialDecryptions  []ThresholdPartialDecryption `json:"partial_decryptions"`
	Tallies             []ThresholdOptionTally       `json:"tallies"`
	ParticipatingCount  uint64                       `json:"participating_count"`
	ParticipatingWeight uint64                       `json:"participating_weight"`
	TallyDigest         string                       `json:"tally_digest"`
}

// Validate checks every structural, identity, weight, option, and threshold
// Paillier public key invariant on cfg (ThresholdPublicKey.Validate relies on
// the keygen dealer for safe-prime and gcd(N, phi(N)) == 1 validity).
func (cfg ThresholdAccordConfig) Validate() error {
	optsValid := true
	for _, opt := range cfg.Options {
		if !validAccordID(opt) {
			optsValid = false
			break
		}
	}
	var pkValid bool
	var thr, tot int64
	if cfg.PublicKey != nil && cfg.PublicKey.Validate() == nil {
		pkValid = true
		thr, tot = int64(cfg.PublicKey.Threshold), int64(cfg.PublicKey.Total)
	}
	voters := make([]accordcore.ThresholdVoterEntry, len(cfg.Voters))
	for i, v := range cfg.Voters {
		valid := v.Public.Validate() == nil
		pid := ""
		if valid {
			pid = v.Public.ID()
		}
		voters[i] = accordcore.ThresholdVoterEntry{Actor: v.Actor, PubId: pid, SigningHex: hex.EncodeToString(v.Public.Signing), PubValid: valid, Weight: v.Weight}
	}
	res, err := accordcore.TryValidateThresholdAccordConfig(accordcore.ThresholdConfigReq{
		AccordIdOk: validAccordID(cfg.AccordID), BallotMode: string(cfg.BallotMode),
		Options: cfg.Options, OptionsAllValid: optsValid, PkValid: pkValid, Threshold: thr, Total: tot,
		Authorities: toThresholdAuthEntries(cfg.Authorities), Voters: voters,
	})
	if err != nil || !res.Ok {
		return ErrAccordSpec
	}
	return nil
}

func canonicalThresholdOptions(opts []string) []string {
	out := slices.Clone(opts)
	slices.Sort(out)
	return out
}

func cloneThresholdPublic(p Public) Public {
	return Public{
		Signing:    slices.Clone(p.Signing),
		Encryption: slices.Clone(p.Encryption),
	}
}

func cloneThresholdAccordConfig(cfg ThresholdAccordConfig) ThresholdAccordConfig {
	out := ThresholdAccordConfig{
		AccordID:   cfg.AccordID,
		BallotMode: cfg.BallotMode,
		Options:    canonicalThresholdOptions(cfg.Options),
		PublicKey:  cfg.PublicKey.Clone(),
	}
	if len(cfg.Voters) > 0 {
		out.Voters = make([]ThresholdVoter, len(cfg.Voters))
		for i, v := range cfg.Voters {
			out.Voters[i] = ThresholdVoter{
				Actor:  v.Actor,
				Public: cloneThresholdPublic(v.Public),
				Weight: v.Weight,
			}
		}
		slices.SortFunc(out.Voters, func(a, b ThresholdVoter) int {
			return strings.Compare(a.Actor, b.Actor)
		})
	}
	if len(cfg.Authorities) > 0 {
		out.Authorities = make([]ThresholdAuthority, len(cfg.Authorities))
		for i, a := range cfg.Authorities {
			out.Authorities[i] = ThresholdAuthority{
				Index:  a.Index,
				Actor:  a.Actor,
				Public: cloneThresholdPublic(a.Public),
			}
		}
		slices.SortFunc(out.Authorities, func(a, b ThresholdAuthority) int {
			if a.Index < b.Index {
				return -1
			}
			if a.Index > b.Index {
				return 1
			}
			return 0
		})
	}
	return out
}

func cloneThresholdSealedBallot(b ThresholdSealedBallot) ThresholdSealedBallot {
	p := cloneSealedBallotPayload(&b.Payload)
	return ThresholdSealedBallot{
		AccordID:  b.AccordID,
		Actor:     b.Actor,
		Payload:   *p,
		Signature: slices.Clone(b.Signature),
	}
}

func cloneThresholdOptionAggregates(aggs []ThresholdOptionAggregate) []ThresholdOptionAggregate {
	if len(aggs) == 0 {
		return nil
	}
	out := make([]ThresholdOptionAggregate, len(aggs))
	for i, a := range aggs {
		out[i] = ThresholdOptionAggregate{
			OptionID:        a.OptionID,
			ApproveCountCT:  slices.Clone(a.ApproveCountCT),
			ApproveWeightCT: slices.Clone(a.ApproveWeightCT),
			DissentCountCT:  slices.Clone(a.DissentCountCT),
			DissentWeightCT: slices.Clone(a.DissentWeightCT),
		}
	}
	return out
}

func cloneThresholdTallySnapshot(s ThresholdTallySnapshot) ThresholdTallySnapshot {
	return ThresholdTallySnapshot{
		AccordID:            s.AccordID,
		AggregateDigest:     s.AggregateDigest,
		ParticipatingCount:  s.ParticipatingCount,
		ParticipatingWeight: s.ParticipatingWeight,
		Aggregates:          cloneThresholdOptionAggregates(s.Aggregates),
	}
}

func cloneThresholdPartialShare(p he.ThresholdPartialShare) he.ThresholdPartialShare {
	return he.ThresholdPartialShare{
		Index:             p.Index,
		PartialCiphertext: slices.Clone(p.PartialCiphertext),
		Proof: he.ChaumPedersenProof{
			A: slices.Clone(p.Proof.A),
			B: slices.Clone(p.Proof.B),
			Z: slices.Clone(p.Proof.Z),
		},
	}
}

func cloneThresholdPartialDecryption(p ThresholdPartialDecryption) ThresholdPartialDecryption {
	out := ThresholdPartialDecryption{
		AccordID:        p.AccordID,
		AggregateDigest: p.AggregateDigest,
		AuthorityIndex:  p.AuthorityIndex,
		AuthorityActor:  p.AuthorityActor,
		Signature:       slices.Clone(p.Signature),
	}
	if len(p.Options) > 0 {
		out.Options = make([]ThresholdOptionPartialShare, len(p.Options))
		for i, o := range p.Options {
			out.Options[i] = ThresholdOptionPartialShare{
				OptionID:           o.OptionID,
				ApproveCountShare:  cloneThresholdPartialShare(o.ApproveCountShare),
				ApproveWeightShare: cloneThresholdPartialShare(o.ApproveWeightShare),
				DissentCountShare:  cloneThresholdPartialShare(o.DissentCountShare),
				DissentWeightShare: cloneThresholdPartialShare(o.DissentWeightShare),
			}
		}
	}
	return out
}

func cloneThresholdAccordTally(t *ThresholdAccordTally) *ThresholdAccordTally {
	if t == nil {
		return nil
	}
	out := &ThresholdAccordTally{
		Config:              cloneThresholdAccordConfig(t.Config),
		Aggregates:          cloneThresholdOptionAggregates(t.Aggregates),
		AggregateDigest:     t.AggregateDigest,
		Tallies:             slices.Clone(t.Tallies),
		ParticipatingCount:  t.ParticipatingCount,
		ParticipatingWeight: t.ParticipatingWeight,
		TallyDigest:         t.TallyDigest,
	}
	if len(t.Ballots) > 0 {
		out.Ballots = make([]ThresholdSealedBallot, len(t.Ballots))
		for i, b := range t.Ballots {
			out.Ballots[i] = cloneThresholdSealedBallot(b)
		}
	}
	if len(t.PartialDecryptions) > 0 {
		out.PartialDecryptions = make([]ThresholdPartialDecryption, len(t.PartialDecryptions))
		for i, p := range t.PartialDecryptions {
			out.PartialDecryptions[i] = cloneThresholdPartialDecryption(p)
		}
	}
	return out
}

func writeThresholdLenFramed(h hash.Hash, s string) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
	h.Write(lenBuf[:])
	h.Write([]byte(s))
}

func thresholdBallotProofDomain(accordID, actor, optionID, slotKind string) []byte {
	total := len(ThresholdBallotProofDomain) + 4*8 + len(accordID) + len(actor) + len(optionID) + len(slotKind)
	buf := make([]byte, 0, total)
	buf = append(buf, ThresholdBallotProofDomain...)
	appendField := func(s string) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, s...)
	}
	appendField(accordID)
	appendField(actor)
	appendField(optionID)
	appendField(slotKind)
	return buf
}

func thresholdShareContextDigest(accordID, aggregateDigest, optionID, slotKind string) []byte {
	h := sha256.New()
	h.Write([]byte(ThresholdPartialContextDomain))
	writeThresholdLenFramed(h, accordID)
	writeThresholdLenFramed(h, aggregateDigest)
	writeThresholdLenFramed(h, optionID)
	writeThresholdLenFramed(h, slotKind)
	return h.Sum(nil)
}

func thresholdBallotSignBytes(b ThresholdSealedBallot) ([]byte, error) {
	unsigned := struct {
		Domain   string              `json:"domain"`
		AccordID string              `json:"accord_id"`
		Actor    string              `json:"actor"`
		Payload  SealedBallotPayload `json:"payload"`
	}{
		Domain:   ThresholdBallotSignDomain,
		AccordID: b.AccordID,
		Actor:    b.Actor,
		Payload:  b.Payload,
	}
	raw, err := json.Marshal(unsigned)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return append([]byte(ThresholdBallotSignDomain), sum[:]...), nil
}

func thresholdPartialSignBytes(p ThresholdPartialDecryption) ([]byte, error) {
	unsigned := struct {
		Domain          string                        `json:"domain"`
		AccordID        string                        `json:"accord_id"`
		AggregateDigest string                        `json:"aggregate_digest"`
		AuthorityIndex  int                           `json:"authority_index"`
		AuthorityActor  string                        `json:"authority_actor"`
		Options         []ThresholdOptionPartialShare `json:"options"`
	}{
		Domain:          ThresholdPartialSignDomain,
		AccordID:        p.AccordID,
		AggregateDigest: p.AggregateDigest,
		AuthorityIndex:  p.AuthorityIndex,
		AuthorityActor:  p.AuthorityActor,
		Options:         p.Options,
	}
	raw, err := json.Marshal(unsigned)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return append([]byte(ThresholdPartialSignDomain), sum[:]...), nil
}

func computeThresholdAggregateDigest(accordID string, ballots []ThresholdSealedBallot, aggs []ThresholdOptionAggregate, partCount, partWeight uint64) (string, error) {
	ballotDigests := make([]string, len(ballots))
	for i, b := range ballots {
		d, err := TryHash(b)
		if err != nil {
			return "", err
		}
		ballotDigests[i] = d
	}
	body := struct {
		Domain              string                     `json:"domain"`
		AccordID            string                     `json:"accord_id"`
		BallotDigests       []string                   `json:"ballot_digests"`
		Aggregates          []ThresholdOptionAggregate `json:"aggregates"`
		ParticipatingCount  uint64                     `json:"participating_count"`
		ParticipatingWeight uint64                     `json:"participating_weight"`
	}{
		Domain:              ThresholdAggregateHashDomain,
		AccordID:            accordID,
		BallotDigests:       ballotDigests,
		Aggregates:          aggs,
		ParticipatingCount:  partCount,
		ParticipatingWeight: partWeight,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func computeThresholdTallyDigest(tally ThresholdAccordTally) (string, error) {
	body := struct {
		Domain              string                       `json:"domain"`
		Config              ThresholdAccordConfig        `json:"config"`
		AggregateDigest     string                       `json:"aggregate_digest"`
		PartialDecryptions  []ThresholdPartialDecryption `json:"partial_decryptions"`
		Tallies             []ThresholdOptionTally       `json:"tallies"`
		ParticipatingCount  uint64                       `json:"participating_count"`
		ParticipatingWeight uint64                       `json:"participating_weight"`
	}{
		Domain:              ThresholdTallyHashDomain,
		Config:              cloneThresholdAccordConfig(tally.Config),
		AggregateDigest:     tally.AggregateDigest,
		PartialDecryptions:  tally.PartialDecryptions,
		Tallies:             tally.Tallies,
		ParticipatingCount:  tally.ParticipatingCount,
		ParticipatingWeight: tally.ParticipatingWeight,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func verifyEd25519(pub Public, msg, sig []byte) bool {
	if len(pub.Signing) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub.Signing, msg, sig)
}

func findThresholdVoter(cfg ThresholdAccordConfig, actor string) (ThresholdVoter, bool) {
	for _, v := range cfg.Voters {
		if v.Actor == actor {
			return v, true
		}
	}
	return ThresholdVoter{}, false
}

func findThresholdAuthorityByIndex(cfg ThresholdAccordConfig, index int) (ThresholdAuthority, bool) {
	for _, a := range cfg.Authorities {
		if a.Index == index {
			return a, true
		}
	}
	return ThresholdAuthority{}, false
}

// EncryptThresholdBallot encrypts a voter's per-option ballot using only the
// threshold Paillier public key, attaches Nexum binary NXOR01 CDS94 bit proofs
// (approve, dissent, mutual-exclusion, and single-choice when configured), and
// signs the ballot with the voter's Ed25519 identity.
func EncryptThresholdBallot(
	cfg ThresholdAccordConfig,
	voter Identity,
	choices map[string]BallotPosition,
	rationaleHash string,
) (ThresholdSealedBallot, error) {
	if err := cfg.Validate(); err != nil {
		return ThresholdSealedBallot{}, err
	}
	if !protocolHash(rationaleHash) {
		return ThresholdSealedBallot{}, ErrAccordSpec
	}
	voterPub, err := voter.Public()
	if err != nil || len(voter.Signing) != ed25519.PrivateKeySize {
		return ThresholdSealedBallot{}, ErrAccordAuthority
	}
	actor := voterPub.ID()
	admitted, ok := findThresholdVoter(cfg, actor)
	if !ok || !bytes.Equal(admitted.Public.Signing, voterPub.Signing) {
		return ThresholdSealedBallot{}, ErrAccordAuthority
	}

	opts := canonicalThresholdOptions(cfg.Options)
	cEntries := make([]accordcore.BallotChoiceEntry, 0, len(choices))
	approveTotal := 0
	for optID, pos := range choices {
		if pos == BallotApprove {
			approveTotal++
		}
		cEntries = append(cEntries, accordcore.BallotChoiceEntry{OptionId: optID, OptionIdValid: true, Position: string(pos)})
	}
	if res, err := accordcore.TryCheckSealedBallotChoices(string(cfg.BallotMode), opts, cEntries, rationaleHash); err != nil {
		return ThresholdSealedBallot{}, ErrAccordSpec
	} else if !res.Ok {
		if res.Code == 12 {
			return ThresholdSealedBallot{}, ErrAccordEquivocation
		}
		return ThresholdSealedBallot{}, ErrAccordSpec
	}

	pub, err := cfg.PublicKey.Paillier()
	if err != nil {
		return ThresholdSealedBallot{}, ErrAccordSpec
	}

	type encOpt struct {
		ballot SealedOptionBallot
		appR   *big.Int
	}
	results := make([]encOpt, len(opts))
	if err := runParallelOrdered(len(opts), 0, func(i int) error {
		optID := opts[i]
		pos := BallotAbstain
		if chosen, exists := choices[optID]; exists {
			pos = chosen
		}
		var appBit, disBit int
		switch pos {
		case BallotApprove:
			appBit = 1
		case BallotDissent:
			disBit = 1
		}

		appCT, appR, err := pub.EncryptBitWithR(appBit)
		if err != nil {
			return err
		}
		appProof, err := pub.ProveBit(
			new(big.Int).SetBytes(appCT),
			appR,
			appBit,
			thresholdBallotProofDomain(cfg.AccordID, actor, optID, sealedSlotApprove),
		)
		if err != nil {
			return err
		}

		disCT, disR, err := pub.EncryptBitWithR(disBit)
		if err != nil {
			return err
		}
		disProof, err := pub.ProveBit(
			new(big.Int).SetBytes(disCT),
			disR,
			disBit,
			thresholdBallotProofDomain(cfg.AccordID, actor, optID, sealedSlotDissent),
		)
		if err != nil {
			return err
		}

		exclCT, err := pub.Add(appCT, disCT)
		if err != nil {
			return err
		}
		exclR := pub.MulUnits(appR, disR)
		if exclR == nil {
			return ErrAccordSpec
		}
		exclProof, err := pub.ProveBit(
			new(big.Int).SetBytes(exclCT),
			exclR,
			appBit+disBit,
			thresholdBallotProofDomain(cfg.AccordID, actor, optID, sealedSlotExclusive),
		)
		if err != nil {
			return err
		}

		results[i] = encOpt{
			ballot: SealedOptionBallot{
				OptionID:       optID,
				ApproveCT:      appCT,
				ApproveProof:   appProof,
				DissentCT:      disCT,
				DissentProof:   disProof,
				ExclusiveProof: exclProof,
			},
			appR: appR,
		}
		return nil
	}); err != nil {
		return ThresholdSealedBallot{}, err
	}

	outOpts := make([]SealedOptionBallot, len(opts))
	prodApproveCT := []byte{1}
	prodApproveR := big.NewInt(1)
	for i := range opts {
		outOpts[i] = results[i].ballot
		if cfg.BallotMode == BallotSingleChoice {
			prodApproveCT, err = pub.Add(prodApproveCT, results[i].ballot.ApproveCT)
			if err != nil {
				return ThresholdSealedBallot{}, err
			}
			prodApproveR = pub.MulUnits(prodApproveR, results[i].appR)
			if prodApproveR == nil {
				return ThresholdSealedBallot{}, ErrAccordSpec
			}
		}
	}

	var singleChoiceProof []byte
	if cfg.BallotMode == BallotSingleChoice {
		singleChoiceProof, err = pub.ProveBit(
			new(big.Int).SetBytes(prodApproveCT),
			prodApproveR,
			approveTotal,
			thresholdBallotProofDomain(cfg.AccordID, actor, "", sealedSlotSingleChoice),
		)
		if err != nil {
			return ThresholdSealedBallot{}, err
		}
	}

	ballot := ThresholdSealedBallot{
		AccordID: cfg.AccordID,
		Actor:    actor,
		Payload: SealedBallotPayload{
			Options:           outOpts,
			SingleChoiceProof: singleChoiceProof,
			RationaleHash:     rationaleHash,
		},
	}
	signMsg, err := thresholdBallotSignBytes(ballot)
	if err != nil {
		return ThresholdSealedBallot{}, err
	}
	ballot.Signature = ed25519.Sign(voter.Signing, signMsg)
	return ballot, nil
}

func isBinaryNXOR01Proof(proof []byte) bool {
	return len(proof) > len(thresholdBitORBinaryMagic) && bytes.HasPrefix(proof, []byte(thresholdBitORBinaryMagic))
}

func verifyThresholdSealedBallot(cfg ThresholdAccordConfig, pub *he.Paillier, ballot ThresholdSealedBallot) error {
	if !validUTF8NoControl(ballot.AccordID) || !validUTF8NoControl(ballot.Actor) || !validSealedBallotStrings(&ballot.Payload) {
		return ErrAccordSpec
	}
	voter, isVoter := findThresholdVoter(cfg, ballot.Actor)
	opts := canonicalThresholdOptions(cfg.Options)
	if res, err := accordcore.TryCheckSealedBallotVerifyMeta(accordcore.SealedBallotVerifyReq{
		ExpectedAccordId: cfg.AccordID, GotAccordId: ballot.AccordID, RationaleHash: ballot.Payload.RationaleHash,
		IsVoter: isVoter, BallotMode: string(cfg.BallotMode), ExpectedOptions: opts, GotOptions: opts,
	}); err != nil {
		return ErrAccordSpec
	} else if !res.Ok {
		return mapAccordCoreErr(res.Code, false, true, nil)
	}
	signMsg, err := thresholdBallotSignBytes(ballot)
	if err != nil {
		return ErrAccordEvidence
	}
	if !verifyEd25519(voter.Public, signMsg, ballot.Signature) {
		return ErrAccordAuthority
	}
	gotOpts := make([]string, len(ballot.Payload.Options))
	anyDisRand := false
	for i, ob := range ballot.Payload.Options {
		gotOpts[i] = ob.OptionID
		if len(ob.DissentRandomness) != 0 {
			anyDisRand = true
		}
	}
	if res, err := accordcore.TryCheckSealedBallotVerifyMeta(accordcore.SealedBallotVerifyReq{
		ExpectedAccordId: cfg.AccordID, GotAccordId: ballot.AccordID, RationaleHash: ballot.Payload.RationaleHash,
		IsVoter: true, BallotMode: string(cfg.BallotMode), HasSingleChoiceProof: len(ballot.Payload.SingleChoiceProof) != 0,
		ExpectedOptions: opts, GotOptions: gotOpts, AnyDissentRandomness: anyDisRand,
	}); err != nil || !res.Ok {
		return ErrAccordSpec
	}

	type bitCheck struct {
		ct     []byte
		proof  []byte
		domain []byte
	}
	checks := make([]bitCheck, 0, len(opts)*3+1)
	prodApproveCT := []byte{1}

	for i, optID := range opts {
		ob := ballot.Payload.Options[i]
		if ob.OptionID != optID || len(ob.DissentRandomness) != 0 {
			return ErrAccordSpec
		}
		if !isBinaryNXOR01Proof(ob.ApproveProof) || !isBinaryNXOR01Proof(ob.DissentProof) || !isBinaryNXOR01Proof(ob.ExclusiveProof) {
			return ErrThresholdBallotProof
		}
		exclCT, err := pub.Add(ob.ApproveCT, ob.DissentCT)
		if err != nil {
			return ErrThresholdBallotProof
		}
		checks = append(checks,
			bitCheck{
				ct:     ob.ApproveCT,
				proof:  ob.ApproveProof,
				domain: thresholdBallotProofDomain(cfg.AccordID, ballot.Actor, optID, sealedSlotApprove),
			},
			bitCheck{
				ct:     ob.DissentCT,
				proof:  ob.DissentProof,
				domain: thresholdBallotProofDomain(cfg.AccordID, ballot.Actor, optID, sealedSlotDissent),
			},
			bitCheck{
				ct:     exclCT,
				proof:  ob.ExclusiveProof,
				domain: thresholdBallotProofDomain(cfg.AccordID, ballot.Actor, optID, sealedSlotExclusive),
			},
		)
		if cfg.BallotMode == BallotSingleChoice {
			prodApproveCT, err = pub.Add(prodApproveCT, ob.ApproveCT)
			if err != nil {
				return ErrThresholdBallotProof
			}
		}
	}

	if cfg.BallotMode == BallotSingleChoice {
		if !isBinaryNXOR01Proof(ballot.Payload.SingleChoiceProof) {
			return ErrThresholdBallotProof
		}
		checks = append(checks, bitCheck{
			ct:     prodApproveCT,
			proof:  ballot.Payload.SingleChoiceProof,
			domain: thresholdBallotProofDomain(cfg.AccordID, ballot.Actor, "", sealedSlotSingleChoice),
		})
	}

	seqInner := resolveSealedWorkers(len(checks), 0) >= 4
	return runParallelOrdered(len(checks), 0, func(idx int) error {
		chk := checks[idx]
		var verifyErr error
		if seqInner {
			verifyErr = pub.VerifyBitSeq(chk.ct, chk.proof, chk.domain)
		} else {
			verifyErr = pub.VerifyBit(chk.ct, chk.proof, chk.domain)
		}
		if verifyErr != nil {
			return ErrThresholdBallotProof
		}
		return nil
	})
}

func computeThresholdAggregates(cfg ThresholdAccordConfig, pub *he.Paillier, ballots []ThresholdSealedBallot) (ThresholdTallySnapshot, error) {
	opts := canonicalThresholdOptions(cfg.Options)
	aggs := make([]ThresholdOptionAggregate, len(opts))
	for i, optID := range opts {
		aggs[i] = ThresholdOptionAggregate{
			OptionID:        optID,
			ApproveCountCT:  []byte{1},
			ApproveWeightCT: []byte{1},
			DissentCountCT:  []byte{1},
			DissentWeightCT: []byte{1},
		}
	}

	voterWeight := make(map[string]uint64, len(cfg.Voters))
	for _, v := range cfg.Voters {
		voterWeight[v.Actor] = v.Weight
	}

	var partCount, partWeight uint64
	for _, b := range ballots {
		w, ok := voterWeight[b.Actor]
		if !ok {
			return ThresholdTallySnapshot{}, ErrAccordAuthority
		}
		partCount++
		partWeight += w
		if len(b.Payload.Options) != len(opts) {
			return ThresholdTallySnapshot{}, ErrAccordEvidence
		}
		for i, ob := range b.Payload.Options {
			if ob.OptionID != opts[i] {
				return ThresholdTallySnapshot{}, ErrAccordEvidence
			}
			var err error
			aggs[i].ApproveCountCT, err = pub.Add(aggs[i].ApproveCountCT, ob.ApproveCT)
			if err != nil {
				return ThresholdTallySnapshot{}, ErrAccordEvidence
			}
			wApp, err := pub.Scale(ob.ApproveCT, w)
			if err != nil {
				return ThresholdTallySnapshot{}, ErrAccordEvidence
			}
			aggs[i].ApproveWeightCT, err = pub.Add(aggs[i].ApproveWeightCT, wApp)
			if err != nil {
				return ThresholdTallySnapshot{}, ErrAccordEvidence
			}
			aggs[i].DissentCountCT, err = pub.Add(aggs[i].DissentCountCT, ob.DissentCT)
			if err != nil {
				return ThresholdTallySnapshot{}, ErrAccordEvidence
			}
			wDis, err := pub.Scale(ob.DissentCT, w)
			if err != nil {
				return ThresholdTallySnapshot{}, ErrAccordEvidence
			}
			aggs[i].DissentWeightCT, err = pub.Add(aggs[i].DissentWeightCT, wDis)
			if err != nil {
				return ThresholdTallySnapshot{}, ErrAccordEvidence
			}
		}
	}

	digest, err := computeThresholdAggregateDigest(cfg.AccordID, ballots, aggs, partCount, partWeight)
	if err != nil {
		return ThresholdTallySnapshot{}, ErrAccordEvidence
	}
	return ThresholdTallySnapshot{
		AccordID:            cfg.AccordID,
		AggregateDigest:     digest,
		ParticipatingCount:  partCount,
		ParticipatingWeight: partWeight,
		Aggregates:          aggs,
	}, nil
}

// ComputeThresholdPartialDecryption produces one authority's Ed25519-signed
// Chaum-Pedersen verifiable partial decryption bundle over every aggregate
// option slot in snapshot.
func ComputeThresholdPartialDecryption(
	cfg ThresholdAccordConfig,
	snapshot ThresholdTallySnapshot,
	authority Identity,
	share *he.ThresholdKeyShare,
) (ThresholdPartialDecryption, error) {
	if err := cfg.Validate(); err != nil {
		return ThresholdPartialDecryption{}, err
	}
	if snapshot.AccordID != cfg.AccordID || !protocolHash(snapshot.AggregateDigest) {
		return ThresholdPartialDecryption{}, ErrAccordStale
	}
	if share == nil {
		return ThresholdPartialDecryption{}, ErrAccordAuthority
	}
	if err := he.VerifyKeyShare(cfg.PublicKey, share); err != nil {
		return ThresholdPartialDecryption{}, ErrAccordAuthority
	}
	authPub, err := authority.Public()
	if err != nil || len(authority.Signing) != ed25519.PrivateKeySize {
		return ThresholdPartialDecryption{}, ErrAccordAuthority
	}
	authEntry, ok := findThresholdAuthorityByIndex(cfg, share.Index)
	if !ok || authEntry.Actor != authPub.ID() || !bytes.Equal(authEntry.Public.Signing, authPub.Signing) {
		return ThresholdPartialDecryption{}, ErrAccordAuthority
	}

	opts := canonicalThresholdOptions(cfg.Options)
	if len(snapshot.Aggregates) != len(opts) {
		return ThresholdPartialDecryption{}, ErrAccordEvidence
	}
	for i, optID := range opts {
		if snapshot.Aggregates[i].OptionID != optID {
			return ThresholdPartialDecryption{}, ErrAccordEvidence
		}
	}

	type partialSlot struct {
		ct  []byte
		ctx []byte
		res he.ThresholdPartialShare
	}
	slots := make([]partialSlot, 0, len(opts)*4)
	for _, agg := range snapshot.Aggregates {
		slots = append(slots,
			partialSlot{ct: agg.ApproveCountCT, ctx: thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotApproveCount)},
			partialSlot{ct: agg.ApproveWeightCT, ctx: thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotApproveWeight)},
			partialSlot{ct: agg.DissentCountCT, ctx: thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotDissentCount)},
			partialSlot{ct: agg.DissentWeightCT, ctx: thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotDissentWeight)},
		)
	}
	reqs := make([]he.ThresholdPartialRequest, len(slots))
	for i := range slots {
		reqs[i] = he.ThresholdPartialRequest{
			Ciphertext:    slots[i].ct,
			ContextDigest: slots[i].ctx,
		}
	}
	batchShares, err := share.PartialDecryptBatch(reqs)
	if err != nil {
		return ThresholdPartialDecryption{}, err
	}
	for i, ps := range batchShares {
		slots[i].res = *ps
	}

	optShares := make([]ThresholdOptionPartialShare, len(opts))
	for i, agg := range snapshot.Aggregates {
		base := i * 4
		optShares[i] = ThresholdOptionPartialShare{
			OptionID:           agg.OptionID,
			ApproveCountShare:  slots[base].res,
			ApproveWeightShare: slots[base+1].res,
			DissentCountShare:  slots[base+2].res,
			DissentWeightShare: slots[base+3].res,
		}
	}

	partial := ThresholdPartialDecryption{
		AccordID:        cfg.AccordID,
		AggregateDigest: snapshot.AggregateDigest,
		AuthorityIndex:  share.Index,
		AuthorityActor:  authEntry.Actor,
		Options:         optShares,
	}
	signMsg, err := thresholdPartialSignBytes(partial)
	if err != nil {
		return ThresholdPartialDecryption{}, err
	}
	partial.Signature = ed25519.Sign(authority.Signing, signMsg)
	return partial, nil
}

// VerifyThresholdPartialDecryption performs pure offline verification of a
// single authority's Ed25519-signed partial decryption bundle and all of its
// Chaum-Pedersen zero-knowledge proofs against cfg and snapshot.
func VerifyThresholdPartialDecryption(
	cfg ThresholdAccordConfig,
	snapshot ThresholdTallySnapshot,
	partial ThresholdPartialDecryption,
) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	return verifyThresholdPartialDecryptionValidated(cfg, snapshot, partial)
}

func verifyThresholdPartialDecryptionValidated(
	cfg ThresholdAccordConfig,
	snapshot ThresholdTallySnapshot,
	partial ThresholdPartialDecryption,
) error {
	if !validUTF8NoControl(partial.AccordID) || !validUTF8NoControl(partial.AggregateDigest) || !validUTF8NoControl(partial.AuthorityActor) {
		return ErrAccordSpec
	}
	authEntry, ok := findThresholdAuthorityByIndex(cfg, partial.AuthorityIndex)
	expOpts := make([]string, len(snapshot.Aggregates))
	for i, agg := range snapshot.Aggregates {
		expOpts[i] = agg.OptionID
	}
	if res, err := accordcore.TryCheckThresholdPartialMeta(accordcore.ThresholdPartialMetaReq{
		ExpectedAccordId: cfg.AccordID, GotAccordId: partial.AccordID,
		ExpectedAggDigest: snapshot.AggregateDigest, GotAggDigest: partial.AggregateDigest,
		AuthorityFound: ok, ExpectedActor: authEntry.Actor, GotActor: partial.AuthorityActor,
		ExpectedOptions: expOpts, GotOptions: expOpts, RoleCountsMatch: true, AllShareIndicesMatch: true,
	}); err != nil {
		return ErrAccordEvidence
	} else if !res.Ok {
		return mapAccordCoreErr(res.Code, false, true, nil)
	}
	signMsg, err := thresholdPartialSignBytes(partial)
	if err != nil {
		return ErrAccordEvidence
	}
	if !verifyEd25519(authEntry.Public, signMsg, partial.Signature) {
		return ErrAccordAuthority
	}
	gotOpts := make([]string, len(partial.Options))
	allIdxMatch := true
	for i, optShare := range partial.Options {
		if !validUTF8NoControl(optShare.OptionID) {
			return ErrAccordEvidence
		}
		gotOpts[i] = optShare.OptionID
		if optShare.ApproveCountShare.Index != partial.AuthorityIndex || optShare.ApproveWeightShare.Index != partial.AuthorityIndex ||
			optShare.DissentCountShare.Index != partial.AuthorityIndex || optShare.DissentWeightShare.Index != partial.AuthorityIndex {
			allIdxMatch = false
		}
	}
	if res, err := accordcore.TryCheckThresholdPartialMeta(accordcore.ThresholdPartialMetaReq{
		ExpectedAccordId: cfg.AccordID, GotAccordId: partial.AccordID,
		ExpectedAggDigest: snapshot.AggregateDigest, GotAggDigest: partial.AggregateDigest,
		AuthorityFound: true, ExpectedActor: authEntry.Actor, GotActor: partial.AuthorityActor,
		ExpectedOptions: expOpts, GotOptions: gotOpts, RoleCountsMatch: true, AllShareIndicesMatch: allIdxMatch,
	}); err != nil {
		return ErrAccordEvidence
	} else if !res.Ok {
		return mapAccordCoreErr(res.Code, false, true, nil)
	}

	type shareCheck struct {
		ct    []byte
		share he.ThresholdPartialShare
		ctx   []byte
	}
	checks := make([]shareCheck, 0, len(snapshot.Aggregates)*4)
	for i, agg := range snapshot.Aggregates {
		optShare := partial.Options[i]
		checks = append(checks,
			shareCheck{agg.ApproveCountCT, optShare.ApproveCountShare, thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotApproveCount)},
			shareCheck{agg.ApproveWeightCT, optShare.ApproveWeightShare, thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotApproveWeight)},
			shareCheck{agg.DissentCountCT, optShare.DissentCountShare, thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotDissentCount)},
			shareCheck{agg.DissentWeightCT, optShare.DissentWeightShare, thresholdShareContextDigest(cfg.AccordID, snapshot.AggregateDigest, agg.OptionID, thresholdSlotDissentWeight)},
		)
	}

	return runParallelOrdered(len(checks), 0, func(idx int) error {
		chk := checks[idx]
		if err := he.VerifyPartialDecryption(cfg.PublicKey, chk.ct, chk.share, chk.ctx); err != nil {
			return ErrThresholdPartialProof
		}
		return nil
	})
}

// ThresholdAccordSession coordinates a concurrency-safe threshold sealed Accord
// lifecycle (voting -> tallying -> finalized) using only public Paillier keys.
type ThresholdAccordSession struct {
	cfg ThresholdAccordConfig // immutable canonical clone
	pub *he.Paillier          // immutable public-key-only Paillier evaluator

	mu        sync.Mutex
	phase     ThresholdAccordPhase
	ballots   map[string]ThresholdSealedBallot
	snapshot  ThresholdTallySnapshot
	partials  map[int]ThresholdPartialDecryption
	finalized *ThresholdAccordTally
}

// NewThresholdAccordSession validates cfg and opens a new session in voting phase.
func NewThresholdAccordSession(cfg ThresholdAccordConfig) (*ThresholdAccordSession, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	canonical := cloneThresholdAccordConfig(cfg)
	pub, err := canonical.PublicKey.Paillier()
	if err != nil {
		return nil, ErrAccordSpec
	}
	return &ThresholdAccordSession{
		cfg:      canonical,
		pub:      pub,
		phase:    ThresholdPhaseVoting,
		ballots:  make(map[string]ThresholdSealedBallot, len(canonical.Voters)),
		partials: make(map[int]ThresholdPartialDecryption, canonical.PublicKey.Total),
	}, nil
}

// Config returns a detached canonical copy of the session's configuration.
func (s *ThresholdAccordSession) Config() ThresholdAccordConfig {
	return cloneThresholdAccordConfig(s.cfg)
}

// Phase reports the current lifecycle phase of the session.
func (s *ThresholdAccordSession) Phase() ThresholdAccordPhase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phase
}

// BallotCount reports the number of verified voter ballots currently recorded.
func (s *ThresholdAccordSession) BallotCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.ballots)
}

// PartialCount reports the number of verified authority partial decryptions recorded.
func (s *ThresholdAccordSession) PartialCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.partials)
}

// SubmitBallot verifies a voter's Ed25519 signature and binary NXOR01 CDS94
// bit proofs and records the sealed ballot if the session is in voting phase.
func (s *ThresholdAccordSession) SubmitBallot(ballot ThresholdSealedBallot) error {
	cloned := cloneThresholdSealedBallot(ballot)

	// Fast fail-closed pre-check before heavy proof verification.
	s.mu.Lock()
	if s.phase != ThresholdPhaseVoting {
		s.mu.Unlock()
		return ErrAccordPhase
	}
	if _, exists := s.ballots[cloned.Actor]; exists {
		s.mu.Unlock()
		return ErrAccordEquivocation
	}
	s.mu.Unlock()

	if err := verifyThresholdSealedBallot(s.cfg, s.pub, cloned); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != ThresholdPhaseVoting {
		return ErrAccordPhase
	}
	if _, exists := s.ballots[cloned.Actor]; exists {
		return ErrAccordEquivocation
	}
	s.ballots[cloned.Actor] = cloned
	return nil
}

func (s *ThresholdAccordSession) sortedBallotsLocked() []ThresholdSealedBallot {
	out := make([]ThresholdSealedBallot, 0, len(s.ballots))
	for _, b := range s.ballots {
		out = append(out, cloneThresholdSealedBallot(b))
	}
	slices.SortFunc(out, func(a, b ThresholdSealedBallot) int {
		return strings.Compare(a.Actor, b.Actor)
	})
	return out
}

func (s *ThresholdAccordSession) sortedPartialsLocked() []ThresholdPartialDecryption {
	out := make([]ThresholdPartialDecryption, 0, len(s.partials))
	for _, p := range s.partials {
		out = append(out, cloneThresholdPartialDecryption(p))
	}
	slices.SortFunc(out, func(a, b ThresholdPartialDecryption) int {
		if a.AuthorityIndex < b.AuthorityIndex {
			return -1
		}
		if a.AuthorityIndex > b.AuthorityIndex {
			return 1
		}
		return 0
	})
	return out
}

// CloseVoting freezes the recorded voter ballot set, computes homomorphic
// aggregates per option and their AggregateDigest, and transitions the session
// from ThresholdPhaseVoting to ThresholdPhaseTallying. Calling CloseVoting when
// already closed returns a detached copy of the frozen snapshot.
func (s *ThresholdAccordSession) CloseVoting() (ThresholdTallySnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != ThresholdPhaseVoting {
		return cloneThresholdTallySnapshot(s.snapshot), nil
	}
	ballots := s.sortedBallotsLocked()
	snap, err := computeThresholdAggregates(s.cfg, s.pub, ballots)
	if err != nil {
		return ThresholdTallySnapshot{}, err
	}
	s.snapshot = snap
	s.phase = ThresholdPhaseTallying
	return cloneThresholdTallySnapshot(snap), nil
}

// Snapshot returns a detached copy of the frozen tally snapshot once voting is closed.
func (s *ThresholdAccordSession) Snapshot() (ThresholdTallySnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase == ThresholdPhaseVoting {
		return ThresholdTallySnapshot{}, ErrAccordPhase
	}
	return cloneThresholdTallySnapshot(s.snapshot), nil
}

// SubmitThresholdPartialDecryption verifies one authority's Ed25519-signed
// Chaum-Pedersen partial decryption bundle against the frozen tally snapshot
// and records it (rejecting duplicate authority indices, wrong phase, invalid
// signatures, wrong context/accordID, or forged ZK proofs).
func (s *ThresholdAccordSession) SubmitThresholdPartialDecryption(partial ThresholdPartialDecryption) error {
	cloned := cloneThresholdPartialDecryption(partial)

	s.mu.Lock()
	if s.phase != ThresholdPhaseTallying {
		s.mu.Unlock()
		return ErrAccordPhase
	}
	if _, dup := s.partials[cloned.AuthorityIndex]; dup {
		s.mu.Unlock()
		return ErrThresholdDuplicateShare
	}
	snap := cloneThresholdTallySnapshot(s.snapshot)
	s.mu.Unlock()

	if err := verifyThresholdPartialDecryptionValidated(s.cfg, snap, cloned); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != ThresholdPhaseTallying {
		return ErrAccordPhase
	}
	if _, dup := s.partials[cloned.AuthorityIndex]; dup {
		return ErrThresholdDuplicateShare
	}
	s.partials[cloned.AuthorityIndex] = cloned
	return nil
}

// SubmitPartialDecryption delegates to SubmitThresholdPartialDecryption.
func (s *ThresholdAccordSession) SubmitPartialDecryption(partial ThresholdPartialDecryption) error {
	return s.SubmitThresholdPartialDecryption(partial)
}

func combineThresholdOptionTallies(
	cfg ThresholdAccordConfig,
	snap ThresholdTallySnapshot,
	partials []ThresholdPartialDecryption,
) ([]ThresholdOptionTally, error) {
	return combineThresholdOptionTalliesVerified(cfg, snap, partials, false)
}

func combineThresholdOptionTalliesVerified(
	cfg ThresholdAccordConfig,
	snap ThresholdTallySnapshot,
	partials []ThresholdPartialDecryption,
	alreadyVerified bool,
) ([]ThresholdOptionTally, error) {
	if len(partials) < cfg.PublicKey.Threshold {
		return nil, ErrThresholdQuorum
	}
	reqs := make([]he.ThresholdCombineRequest, 0, len(snap.Aggregates)*4)
	for i, agg := range snap.Aggregates {
		acShares := make([]he.ThresholdPartialShare, len(partials))
		awShares := make([]he.ThresholdPartialShare, len(partials))
		dcShares := make([]he.ThresholdPartialShare, len(partials))
		dwShares := make([]he.ThresholdPartialShare, len(partials))
		for j, p := range partials {
			acShares[j] = p.Options[i].ApproveCountShare
			awShares[j] = p.Options[i].ApproveWeightShare
			dcShares[j] = p.Options[i].DissentCountShare
			dwShares[j] = p.Options[i].DissentWeightShare
		}
		reqs = append(reqs,
			he.ThresholdCombineRequest{Ciphertext: agg.ApproveCountCT, Partials: acShares, ContextDigest: thresholdShareContextDigest(cfg.AccordID, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveCount)},
			he.ThresholdCombineRequest{Ciphertext: agg.ApproveWeightCT, Partials: awShares, ContextDigest: thresholdShareContextDigest(cfg.AccordID, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveWeight)},
			he.ThresholdCombineRequest{Ciphertext: agg.DissentCountCT, Partials: dcShares, ContextDigest: thresholdShareContextDigest(cfg.AccordID, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentCount)},
			he.ThresholdCombineRequest{Ciphertext: agg.DissentWeightCT, Partials: dwShares, ContextDigest: thresholdShareContextDigest(cfg.AccordID, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentWeight)},
		)
	}
	vals, err := he.CombinePartialDecryptionsBatch(cfg.PublicKey, reqs, alreadyVerified)
	if err != nil {
		return nil, ErrAccordEvidence
	}
	uVals := make([]uint64, len(vals))
	for i, v := range vals {
		if v == nil || !v.IsUint64() {
			return nil, ErrAccordEvidence
		}
		uVals[i] = v.Uint64()
	}

	tallies := make([]ThresholdOptionTally, len(snap.Aggregates))
	for i, agg := range snap.Aggregates {
		base := i * 4
		appCnt, appWt, disCnt, disWt := uVals[base], uVals[base+1], uVals[base+2], uVals[base+3]
		if bRes, bErr := accordcore.TryCheckSealedTallyOptionBounds(accordcore.TallyBoundsReq{
			ExpectedOptionId: agg.OptionID, GotOptionId: agg.OptionID, PartCount: snap.ParticipatingCount, PartWeight: snap.ParticipatingWeight,
			ApproveCount: appCnt, ApproveWeight: appWt, DissentCount: disCnt, DissentWeight: disWt,
		}); bErr != nil || !bRes.Ok {
			return nil, ErrAccordEvidence
		}
		tallies[i] = ThresholdOptionTally{OptionID: agg.OptionID, ApproveCount: appCnt, ApproveWeight: appWt, DissentCount: disCnt, DissentWeight: disWt}
	}
	return tallies, nil
}

// FinalizeThresholdTally combines >= t verified partial decryptions via Lagrange
// interpolation in the exponent, verifies the complete offline tally bundle, and
// transitions the session to ThresholdPhaseFinalized. Fails closed if voting is
// still open or fewer than t valid shares have been collected.
func (s *ThresholdAccordSession) FinalizeThresholdTally() (*ThresholdAccordTally, error) {
	s.mu.Lock()
	if s.phase == ThresholdPhaseFinalized && s.finalized != nil {
		out := cloneThresholdAccordTally(s.finalized)
		s.mu.Unlock()
		return out, nil
	}
	if s.phase != ThresholdPhaseTallying {
		s.mu.Unlock()
		return nil, ErrAccordPhase
	}
	if len(s.partials) < s.cfg.PublicKey.Threshold {
		s.mu.Unlock()
		return nil, ErrThresholdQuorum
	}
	ballots := s.sortedBallotsLocked()
	snap := cloneThresholdTallySnapshot(s.snapshot)
	partials := s.sortedPartialsLocked()
	s.mu.Unlock()

	tallies, err := combineThresholdOptionTalliesVerified(s.cfg, snap, partials, true)
	if err != nil {
		return nil, err
	}

	result := ThresholdAccordTally{
		Config:              cloneThresholdAccordConfig(s.cfg),
		Ballots:             ballots,
		Aggregates:          snap.Aggregates,
		AggregateDigest:     snap.AggregateDigest,
		PartialDecryptions:  partials,
		Tallies:             tallies,
		ParticipatingCount:  snap.ParticipatingCount,
		ParticipatingWeight: snap.ParticipatingWeight,
	}
	tallyDigest, err := computeThresholdTallyDigest(result)
	if err != nil {
		return nil, ErrAccordEvidence
	}
	result.TallyDigest = tallyDigest

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase == ThresholdPhaseFinalized && s.finalized != nil {
		return cloneThresholdAccordTally(s.finalized), nil
	}
	s.finalized = cloneThresholdAccordTally(&result)
	s.phase = ThresholdPhaseFinalized
	return cloneThresholdAccordTally(s.finalized), nil
}

// VerifyThresholdAccordTally performs complete, pure offline verification of a
// finalized ThresholdAccordTally using only public keys:
//  1. Validates ThresholdAccordConfig & Feldman commitments on ThresholdPublicKey
//     (relying on the keygen dealer for safe-prime and gcd(N, phi(N)) == 1 validity).
//  2. Verifies every voter's Ed25519 signature and binary NXOR01 CDS94 bit proofs.
//  3. Recomputes every homomorphic option aggregate and AggregateDigest from scratch.
//  4. Verifies >= t distinct Ed25519-signed authority partial decryptions and
//     every Chaum-Pedersen ZK proof (rejecting duplicates, swapped indices,
//     corrupted shares, or wrong accord/aggregate context).
//  5. Independently reconstructs plaintext tallies via Lagrange combination and
//     asserts exact equality with tally.Tallies and tally.TallyDigest.
func VerifyThresholdAccordTally(tally ThresholdAccordTally) error {
	if err := tally.Config.Validate(); err != nil {
		return err
	}
	cfg := cloneThresholdAccordConfig(tally.Config)
	pub, err := cfg.PublicKey.Paillier()
	if err != nil {
		return ErrAccordSpec
	}

	// 1. Verify all voter ballots (unique voters, canonical sort, Ed25519 sig, binary NXOR01 CDS94 proofs).
	seenVoters := make(map[string]bool, len(tally.Ballots))
	for i, b := range tally.Ballots {
		if seenVoters[b.Actor] {
			return ErrAccordEquivocation
		}
		if i > 0 && strings.Compare(tally.Ballots[i-1].Actor, b.Actor) >= 0 {
			return ErrAccordEvidence
		}
		seenVoters[b.Actor] = true
	}
	if err := runParallelOrdered(len(tally.Ballots), 0, func(i int) error {
		return verifyThresholdSealedBallot(cfg, pub, tally.Ballots[i])
	}); err != nil {
		return err
	}

	// 2. Recompute homomorphic aggregates & AggregateDigest from verified ballots.
	snap, err := computeThresholdAggregates(cfg, pub, tally.Ballots)
	if err != nil {
		return err
	}
	if tally.ParticipatingCount != snap.ParticipatingCount ||
		tally.ParticipatingWeight != snap.ParticipatingWeight ||
		tally.AggregateDigest != snap.AggregateDigest ||
		len(tally.Aggregates) != len(snap.Aggregates) {
		return ErrAccordEvidence
	}
	for i, want := range snap.Aggregates {
		got := tally.Aggregates[i]
		if got.OptionID != want.OptionID ||
			!bytes.Equal(got.ApproveCountCT, want.ApproveCountCT) ||
			!bytes.Equal(got.ApproveWeightCT, want.ApproveWeightCT) ||
			!bytes.Equal(got.DissentCountCT, want.DissentCountCT) ||
			!bytes.Equal(got.DissentWeightCT, want.DissentWeightCT) {
			return ErrAccordEvidence
		}
	}

	// 3. Verify partial decryptions: reject duplicates first, require >= t, verify ALL shares.
	pMeta := make([]accordcore.PartialMetaEntry, len(tally.PartialDecryptions))
	for i, p := range tally.PartialDecryptions {
		pMeta[i] = accordcore.PartialMetaEntry{AuthorityIndex: int64(p.AuthorityIndex), AuthorityActor: p.AuthorityActor}
	}
	if qRes, qErr := accordcore.TryCheckThresholdPartialsQuorum(accordcore.ThresholdPartialsCheckReq{
		Threshold: int64(cfg.PublicKey.Threshold), Partials: pMeta,
	}); qErr != nil {
		return ErrThresholdDuplicateShare
	} else if !qRes.Ok {
		return mapAccordCoreErr(qRes.Code, false, true, nil)
	}
	if err := runParallelOrdered(len(tally.PartialDecryptions), 0, func(i int) error {
		return verifyThresholdPartialDecryptionValidated(cfg, snap, tally.PartialDecryptions[i])
	}); err != nil {
		return err
	}

	// 4. Reconstruct plaintext tallies via Lagrange combination and check exact equality.
	reconstructed, err := combineThresholdOptionTalliesVerified(cfg, snap, tally.PartialDecryptions, true)
	if err != nil {
		return err
	}
	if len(tally.Tallies) != len(reconstructed) {
		return ErrAccordEvidence
	}
	for i, want := range reconstructed {
		got := tally.Tallies[i]
		if got != want {
			return ErrAccordEvidence
		}
	}

	// 5. Verify canonical TallyDigest.
	wantDigest, err := computeThresholdTallyDigest(tally)
	if err != nil || tally.TallyDigest != wantDigest {
		return ErrAccordEvidence
	}
	return nil
}
