package nex

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

const (
	sealedProofDomainPrefix         = "github.com/WillBeebe/nexum/v2/accord/sealed-proof/v1\x00"
	sealedSlotApprove               = "approve"
	sealedSlotDissent               = "dissent"
	sealedSlotExclusive             = "exclusive"
	sealedSlotSingleChoice          = "single_choice"
	sealedTallyKeyCheckpointVersion = 1
	maxSealedVerifyWorkers          = 64
)

func sealedParallelWorkers(n int) int {
	if n <= 1 {
		return 1
	}
	w := runtime.GOMAXPROCS(0)
	if w <= 1 {
		return 1
	}
	if w > maxSealedVerifyWorkers {
		w = maxSealedVerifyWorkers
	}
	if w > n {
		w = n
	}
	return w
}

func resolveSealedWorkers(n, workers int) int {
	if n <= 1 || workers == 1 {
		return 1
	}
	if workers <= 0 {
		return sealedParallelWorkers(n)
	}
	if workers > maxSealedVerifyWorkers {
		workers = maxSealedVerifyWorkers
	}
	if workers > n {
		workers = n
	}
	return workers
}

// runParallelOrdered executes fn(i) for i in [0, n) using a bounded worker pool
// and returns the lowest-index non-nil error, preserving exact sequential error
// determinism. When workers <= 1 or n <= 1, it executes sequentially in-place
// with zero goroutine overhead.
func runParallelOrdered(n, workers int, fn func(i int) error) error {
	if n <= 0 {
		return nil
	}
	w := resolveSealedWorkers(n, workers)
	if w <= 1 {
		for i := 0; i < n; i++ {
			if err := fn(i); err != nil {
				return err
			}
		}
		return nil
	}
	errs := make([]error, n)
	var next atomic.Int64
	var minFail atomic.Int64
	minFail.Store(int64(n))

	var wg sync.WaitGroup
	wg.Add(w)
	for g := 0; g < w; g++ {
		go func() {
			defer wg.Done()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= n || int64(idx) >= minFail.Load() {
					return
				}
				if err := fn(idx); err != nil {
					errs[idx] = err
					for {
						cur := minFail.Load()
						if int64(idx) >= cur {
							break
						}
						if minFail.CompareAndSwap(cur, int64(idx)) {
							break
						}
					}
				}
			}
		}()
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		if errs[i] != nil {
			return errs[i]
		}
	}
	return nil
}

func (a *Accord) sealedPublicKey() (*he.Paillier, error) {
	if a.sealedPub != nil {
		return a.sealedPub, nil
	}
	if a.spec.SealedTally == nil {
		return nil, ErrAccordSpec
	}
	pub, err := he.FromPublic(a.spec.SealedTally.PublicKey)
	if err != nil {
		return nil, ErrAccordSpec
	}
	a.sealedPub = pub
	return pub, nil
}

// SealedTallyConfig configures Paillier threshold/authority tallying for a
// BallotPrivacySealedPaillier Accord.
type SealedTallyConfig struct {
	PublicKey      []byte `json:"public_key"`
	TallyAuthority string `json:"tally_authority"`
}

// SealedOptionBallot carries one participant's encrypted {0,1} approve and
// dissent ciphertexts and CDS94 zero-knowledge proofs for a single option.
// When the voter has already publicly vetoed OptionID, DissentRandomness must
// open DissentCT == E(1; r) mod N^2, preventing vote+veto equivocation without
// revealing positions on non-vetoed options.
type SealedOptionBallot struct {
	OptionID          string `json:"option_id"`
	ApproveCT         []byte `json:"approve_ct"`
	ApproveProof      []byte `json:"approve_proof"`
	DissentCT         []byte `json:"dissent_ct"`
	DissentProof      []byte `json:"dissent_proof"`
	ExclusiveProof    []byte `json:"exclusive_proof"`
	DissentRandomness []byte `json:"dissent_randomness,omitempty"`
}

// SealedBallotPayload carries a participant's complete encrypted ballot across
// all genesis options plus an optional single-choice sum proof.
type SealedBallotPayload struct {
	Options           []SealedOptionBallot `json:"options"`
	SingleChoiceProof []byte               `json:"single_choice_proof,omitempty"`
	RationaleHash     string               `json:"rationale_hash"`
}

// RecordedSealedOption preserves one participant's verified encrypted approve
// and dissent ciphertexts for an option without revealing their position.
type RecordedSealedOption struct {
	OptionID  string `json:"option_id"`
	ApproveCT []byte `json:"approve_ct"`
	DissentCT []byte `json:"dissent_ct"`
}

// RecordedSealedBallot preserves one participant's verified encrypted ballot
// metadata and opaque ciphertexts on AccordView.
type RecordedSealedBallot struct {
	Actor         string                 `json:"actor"`
	GrantID       string                 `json:"grant_id"`
	Weight        uint64                 `json:"weight"`
	DomainRoles   []string               `json:"domain_roles,omitempty"`
	Options       []RecordedSealedOption `json:"options"`
	RationaleHash string                 `json:"rationale_hash"`
	Height        uint64                 `json:"height"`
	ReceiptHash   string                 `json:"receipt_hash"`
}

// SealedRoleTallyProof pairs decrypted mandatory-role approval totals for an
// option with GMR-backed Paillier equality proofs over the role's aggregate.
type SealedRoleTallyProof struct {
	Role               string `json:"role"`
	ApproveCount       uint64 `json:"approve_count"`
	ApproveCountProof  []byte `json:"approve_count_proof"`
	ApproveWeight      uint64 `json:"approve_weight"`
	ApproveWeightProof []byte `json:"approve_weight_proof"`
}

// SealedOptionTallyProof pairs decrypted option totals with GMR-backed
// Paillier equality proofs over the kernel-computed homomorphic aggregates.
type SealedOptionTallyProof struct {
	OptionID           string                 `json:"option_id"`
	ApproveCount       uint64                 `json:"approve_count"`
	ApproveCountProof  []byte                 `json:"approve_count_proof"`
	ApproveWeight      uint64                 `json:"approve_weight"`
	ApproveWeightProof []byte                 `json:"approve_weight_proof"`
	DissentCount       uint64                 `json:"dissent_count"`
	DissentCountProof  []byte                 `json:"dissent_count_proof"`
	DissentWeight      uint64                 `json:"dissent_weight"`
	DissentWeightProof []byte                 `json:"dissent_weight_proof"`
	RoleTallies        []SealedRoleTallyProof `json:"role_tallies,omitempty"`
}

// SealedTallyProof holds the decrypted aggregate totals and GMR-backed
// zero-knowledge equality proofs for every option in a sealed Accord.
type SealedTallyProof struct {
	Options []SealedOptionTallyProof `json:"options"`
}

// SealedTallyKey wraps the TallyAuthority's private Paillier key and decrypts
// only homomorphically aggregated tallies — never individual sealed ballots.
type SealedTallyKey struct {
	p *he.Paillier
}

// NewSealedTallyKey generates a fresh Paillier tally key of bit length bits
// (even, [he.MinPaillierBits, he.MaxPaillierBits], i.e., 3072..8192;
// he.DefaultPaillierBits = 3072). Values below 3072 fail closed.
func NewSealedTallyKey(bits int) (*SealedTallyKey, error) {
	p, err := he.NewPaillier(bits)
	if err != nil {
		return nil, err
	}
	return &SealedTallyKey{p: p}, nil
}

// PublicKey returns the canonical public Paillier modulus bytes.
func (k *SealedTallyKey) PublicKey() []byte {
	if k == nil || k.p == nil {
		return nil
	}
	return k.p.N().Bytes()
}

// SealedTallyPrivateState holds secret Paillier key material for encrypted
// local checkpoints only. Never emit in public receipts, bundles, or logs.
type SealedTallyPrivateState struct {
	Version int    `json:"version"`
	N       []byte `json:"n"`
	Lambda  []byte `json:"lambda"`
	Mu      []byte `json:"mu"`
}

// ExportPrivateState returns a detached copy of the Paillier private key
// suitable for encryption inside an application-owned vault.
func (k *SealedTallyKey) ExportPrivateState() (SealedTallyPrivateState, error) {
	if k == nil || k.p == nil {
		return SealedTallyPrivateState{}, ErrAccordAuthority
	}
	ps := k.p.PrivateState()
	return SealedTallyPrivateState{
		Version: sealedTallyKeyCheckpointVersion,
		N:       slices.Clone(ps.N),
		Lambda:  slices.Clone(ps.Lambda),
		Mu:      slices.Clone(ps.Mu),
	}, nil
}

// RestoreSealedTallyKey validates and reconstructs a SealedTallyKey from
// an encrypted checkpoint state.
func RestoreSealedTallyKey(state SealedTallyPrivateState) (*SealedTallyKey, error) {
	if state.Version != sealedTallyKeyCheckpointVersion {
		return nil, ErrCorruptStore
	}
	p, err := he.RestorePrivate(he.PrivateState{
		N:      state.N,
		Lambda: state.Lambda,
		Mu:     state.Mu,
	})
	if err != nil {
		return nil, ErrCorruptStore
	}
	return &SealedTallyKey{p: p}, nil
}

// EncryptSealedBallot encrypts a voter's per-option positions using only the
// Accord's public Paillier key and generates domain-separated CDS94 OR-proofs.
func EncryptSealedBallot(spec AccordSpec, accordID, actor string, choices map[string]BallotPosition, rationaleHash string) (*SealedBallotPayload, error) {
	return EncryptSealedBallotWithVetoes(spec, accordID, actor, choices, nil, rationaleHash)
}

// EncryptSealedBallotWithVetoes encrypts a voter's sealed ballot and attaches
// DissentRandomness openings on every option in vetoedOptions (which must have
// position BallotDissent in choices) so a voter who already vetoed those options
// proves non-equivocation without revealing choices on non-vetoed options.
func EncryptSealedBallotWithVetoes(spec AccordSpec, accordID, actor string, choices map[string]BallotPosition, vetoedOptions []string, rationaleHash string) (*SealedBallotPayload, error) {
	payload, _, err := EncryptSealedBallotWithOpenings(spec, accordID, actor, choices, vetoedOptions, rationaleHash)
	return payload, err
}

// EncryptSealedBallotWithOpenings behaves like EncryptSealedBallotWithVetoes
// and additionally returns the canonical per-option dissent randomness for
// every BallotDissent option so the voter can later supply
// VetoPayload.DissentRandomness if they veto a dissented option after voting.
func EncryptSealedBallotWithOpenings(spec AccordSpec, accordID, actor string, choices map[string]BallotPosition, vetoedOptions []string, rationaleHash string) (*SealedBallotPayload, map[string][]byte, error) {
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}
	if spec.Rules.BallotPrivacy != BallotPrivacySealedPaillier || spec.SealedTally == nil {
		return nil, nil, ErrAccordSpec
	}
	if !protocolHash(accordID) || accordID != spec.ID() {
		return nil, nil, ErrAccordStale
	}
	if !protocolHash(actor) || !protocolHash(rationaleHash) {
		return nil, nil, ErrAccordSpec
	}
	pub, err := he.FromPublic(spec.SealedTally.PublicKey)
	if err != nil {
		return nil, nil, ErrAccordSpec
	}

	opts := make([]AccordOption, len(spec.Options))
	for i, o := range spec.Options {
		opts[i] = cloneAccordOption(o)
	}
	slices.SortFunc(opts, func(a, b AccordOption) int {
		return strings.Compare(a.ID, b.ID)
	})
	declared := make(map[string]bool, len(opts))
	for _, o := range opts {
		declared[o.ID] = true
	}

	approveTotal := 0
	for optID, pos := range choices {
		if !declared[optID] || !allowedBallotPosition(pos) {
			return nil, nil, ErrAccordSpec
		}
		if pos == BallotApprove {
			approveTotal++
		}
	}
	if spec.Rules.BallotMode == BallotSingleChoice && approveTotal > 1 {
		return nil, nil, ErrAccordEquivocation
	}

	vetoed := make(map[string]bool, len(vetoedOptions))
	for _, optID := range vetoedOptions {
		if !declared[optID] || vetoed[optID] {
			return nil, nil, ErrAccordSpec
		}
		if choices[optID] != BallotDissent {
			return nil, nil, ErrAccordEquivocation
		}
		vetoed[optID] = true
	}

	type encryptedOptionResult struct {
		ballot    SealedOptionBallot
		appR      *big.Int
		disRBytes []byte
		disBit    int
	}
	encResults := make([]encryptedOptionResult, len(opts))
	if err := runParallelOrdered(len(opts), 0, func(i int) error {
		opt := opts[i]
		pos := BallotAbstain
		if chosen, ok := choices[opt.ID]; ok {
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
		appProof, err := pub.ProveBit(new(big.Int).SetBytes(appCT), appR, appBit, sealedProofDomain(accordID, actor, opt.ID, sealedSlotApprove))
		if err != nil {
			return err
		}

		disCT, disR, err := pub.EncryptBitWithR(disBit)
		if err != nil {
			return err
		}
		disProof, err := pub.ProveBit(new(big.Int).SetBytes(disCT), disR, disBit, sealedProofDomain(accordID, actor, opt.ID, sealedSlotDissent))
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
		exclProof, err := pub.ProveBit(new(big.Int).SetBytes(exclCT), exclR, appBit+disBit, sealedProofDomain(accordID, actor, opt.ID, sealedSlotExclusive))
		if err != nil {
			return err
		}

		var disRandBytes []byte
		var disOpenBytes []byte
		if disBit == 1 {
			disOpenBytes = disR.Bytes()
		}
		if vetoed[opt.ID] {
			disRandBytes = disR.Bytes()
		}

		encResults[i] = encryptedOptionResult{
			ballot: SealedOptionBallot{
				OptionID:          opt.ID,
				ApproveCT:         appCT,
				ApproveProof:      appProof,
				DissentCT:         disCT,
				DissentProof:      disProof,
				ExclusiveProof:    exclProof,
				DissentRandomness: disRandBytes,
			},
			appR:      appR,
			disRBytes: disOpenBytes,
			disBit:    disBit,
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}

	outOpts := make([]SealedOptionBallot, len(opts))
	dissentOpenings := make(map[string][]byte)
	prodApproveCT := []byte{1}
	prodApproveR := big.NewInt(1)

	for i, opt := range opts {
		res := encResults[i]
		if spec.Rules.BallotMode == BallotSingleChoice {
			prodApproveCT, err = pub.Add(prodApproveCT, res.ballot.ApproveCT)
			if err != nil {
				return nil, nil, err
			}
			prodApproveR = pub.MulUnits(prodApproveR, res.appR)
			if prodApproveR == nil {
				return nil, nil, ErrAccordSpec
			}
		}
		if res.disBit == 1 {
			dissentOpenings[opt.ID] = res.disRBytes
		}
		outOpts[i] = res.ballot
	}

	var singleChoiceProof []byte
	if spec.Rules.BallotMode == BallotSingleChoice {
		singleChoiceProof, err = pub.ProveBit(
			new(big.Int).SetBytes(prodApproveCT),
			prodApproveR,
			approveTotal,
			sealedProofDomain(accordID, actor, "", sealedSlotSingleChoice),
		)
		if err != nil {
			return nil, nil, err
		}
	}

	return &SealedBallotPayload{
		Options:           outOpts,
		SingleChoiceProof: singleChoiceProof,
		RationaleHash:     rationaleHash,
	}, dissentOpenings, nil
}

// TallyAccord replays bundle offline, homomorphically aggregates the sealed
// ballots per option and mandatory role, and decrypts ONLY the aggregated
// totals along with GMR-backed Paillier equality proofs.
func (k *SealedTallyKey) TallyAccord(bundle AccordBundle) (*SealedTallyProof, error) {
	return k.tallyAccordWithWorkers(bundle, 0)
}

func (k *SealedTallyKey) tallyAccordWithWorkers(bundle AccordBundle, workers int) (*SealedTallyProof, error) {
	if k == nil || k.p == nil {
		return nil, ErrAccordAuthority
	}
	if !validAccordBundleStrings(bundle) {
		return nil, ErrAccordSpec
	}
	expectedID := bundle.Spec.ID()
	expectedHead := expectedID
	if len(bundle.Events) > 0 {
		expectedHead = bundle.Events[len(bundle.Events)-1].ReceiptHash
	}
	a, err := replayAccordBundleWithWorkers(bundle, expectedID, expectedHead, workers)
	if err != nil {
		return nil, err
	}
	if a.spec.Rules.BallotPrivacy != BallotPrivacySealedPaillier || a.spec.SealedTally == nil {
		return nil, ErrAccordSpec
	}
	if !bytes.Equal(a.spec.SealedTally.PublicKey, k.PublicKey()) {
		return nil, ErrAccordAuthority
	}

	pub, err := a.sealedPublicKey()
	if err != nil {
		return nil, ErrAccordSpec
	}
	aggs, err := computeSealedAggregatesWithPub(a.spec, a.view, pub, workers)
	if err != nil {
		return nil, err
	}

	type sealedDecryptJob struct {
		ct    []byte
		val   uint64
		proof []byte
	}
	totalJobs := 0
	for _, agg := range aggs {
		totalJobs += 4 + 2*len(agg.requiredRoles)
	}
	jobs := make([]sealedDecryptJob, 0, totalJobs)
	for _, agg := range aggs {
		jobs = append(jobs,
			sealedDecryptJob{ct: agg.approveCountCT},
			sealedDecryptJob{ct: agg.approveWeightCT},
			sealedDecryptJob{ct: agg.dissentCountCT},
			sealedDecryptJob{ct: agg.dissentWeightCT},
		)
		for _, req := range agg.requiredRoles {
			jobs = append(jobs,
				sealedDecryptJob{ct: agg.roleCountCT[req.Role]},
				sealedDecryptJob{ct: agg.roleWeightCT[req.Role]},
			)
		}
	}

	if err := runParallelOrdered(len(jobs), workers, func(idx int) error {
		m, proof, err := k.p.DecryptAndProve(jobs[idx].ct)
		if err != nil || !m.IsUint64() {
			return ErrAccordEvidence
		}
		jobs[idx].val = m.Uint64()
		jobs[idx].proof = proof
		return nil
	}); err != nil {
		return nil, err
	}

	optProofs := make([]SealedOptionTallyProof, len(aggs))
	pos := 0
	for i, agg := range aggs {
		appCnt, appCntProof := jobs[pos].val, jobs[pos].proof
		appWt, appWtProof := jobs[pos+1].val, jobs[pos+1].proof
		disCnt, disCntProof := jobs[pos+2].val, jobs[pos+2].proof
		disWt, disWtProof := jobs[pos+3].val, jobs[pos+3].proof
		pos += 4

		var roleProofs []SealedRoleTallyProof
		if len(agg.requiredRoles) > 0 {
			roleProofs = make([]SealedRoleTallyProof, len(agg.requiredRoles))
			for j, req := range agg.requiredRoles {
				roleProofs[j] = SealedRoleTallyProof{
					Role:               req.Role,
					ApproveCount:       jobs[pos].val,
					ApproveCountProof:  jobs[pos].proof,
					ApproveWeight:      jobs[pos+1].val,
					ApproveWeightProof: jobs[pos+1].proof,
				}
				pos += 2
			}
		}

		optProofs[i] = SealedOptionTallyProof{
			OptionID:           agg.optionID,
			ApproveCount:       appCnt,
			ApproveCountProof:  appCntProof,
			ApproveWeight:      appWt,
			ApproveWeightProof: appWtProof,
			DissentCount:       disCnt,
			DissentCountProof:  disCntProof,
			DissentWeight:      disWt,
			DissentWeightProof: disWtProof,
			RoleTallies:        roleProofs,
		}
	}

	return &SealedTallyProof{Options: optProofs}, nil
}

func validateSealedAccordSpec(s AccordSpec, parties map[string]bool, actorPerms map[string]map[AccordPermission]bool) error {
	switch s.Rules.BallotPrivacy {
	case "", BallotPrivacyPublic:
		if s.SealedTally != nil {
			return ErrAccordSpec
		}
		return nil
	case BallotPrivacySealedPaillier:
		if s.AllowProposals || len(s.Options) < 1 || s.SealedTally == nil {
			return ErrAccordSpec
		}
		if _, err := he.FromPublic(s.SealedTally.PublicKey); err != nil {
			return ErrAccordSpec
		}
		if !parties[s.SealedTally.TallyAuthority] || !actorPerms[s.SealedTally.TallyAuthority][AccordPermitResolve] {
			return ErrAccordSpec
		}
		return nil
	default:
		return ErrAccordSpec
	}
}

func sealedProofDomain(accordID, actor, optionID, slotKind string) []byte {
	total := len(sealedProofDomainPrefix) + 4*8 + len(accordID) + len(actor) + len(optionID) + len(slotKind)
	buf := make([]byte, 0, total)
	buf = append(buf, sealedProofDomainPrefix...)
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

func verifySealedDissentOpening(pub *he.Paillier, dissentCT, dissentRand []byte) bool {
	if pub == nil || len(dissentRand) == 0 || dissentRand[0] == 0 || len(dissentRand) > len(pub.N().Bytes()) {
		return false
	}
	r := new(big.Int).SetBytes(dissentRand)
	expectedCT, err := pub.EncryptWithR(big.NewInt(1), r)
	if err != nil {
		return false
	}
	return pub.Equal(expectedCT, dissentCT)
}

type sealedCheckKind uint8

const (
	sealedCheckVetoOpening sealedCheckKind = iota
	sealedCheckBitProof
	sealedCheckExclusiveProof
	sealedCheckSingleChoiceProof
	sealedCheckStandaloneVetoOpening
)

type sealedCheckTask struct {
	kind              sealedCheckKind
	pub               *he.Paillier
	accordID          string
	actor             string
	optionID          string
	slotKind          string
	vetoed            bool
	ct                []byte
	ct2               []byte
	proof             []byte
	dissentRandomness []byte
	allApproveCTs     [][]byte
}

func (t sealedCheckTask) run(seq bool) error {
	verifyBit := func(ct, proof, domain []byte) error {
		if seq {
			return t.pub.VerifyBitSeq(ct, proof, domain)
		}
		return t.pub.VerifyBit(ct, proof, domain)
	}
	switch t.kind {
	case sealedCheckVetoOpening:
		if t.vetoed {
			if !verifySealedDissentOpening(t.pub, t.ct, t.dissentRandomness) {
				return ErrAccordEquivocation
			}
		} else if len(t.dissentRandomness) != 0 {
			return ErrAccordSpec
		}
		return nil
	case sealedCheckBitProof:
		if err := verifyBit(t.ct, t.proof, sealedProofDomain(t.accordID, t.actor, t.optionID, t.slotKind)); err != nil {
			return ErrAccordEvidence
		}
		return nil
	case sealedCheckExclusiveProof:
		exclCT, err := t.pub.Add(t.ct, t.ct2)
		if err != nil {
			return ErrAccordEvidence
		}
		if err := verifyBit(exclCT, t.proof, sealedProofDomain(t.accordID, t.actor, t.optionID, sealedSlotExclusive)); err != nil {
			return ErrAccordEvidence
		}
		return nil
	case sealedCheckSingleChoiceProof:
		prodApproveCT := []byte{1}
		for _, appCT := range t.allApproveCTs {
			var err error
			prodApproveCT, err = t.pub.Add(prodApproveCT, appCT)
			if err != nil {
				return ErrAccordEvidence
			}
		}
		if err := verifyBit(prodApproveCT, t.proof, sealedProofDomain(t.accordID, t.actor, "", sealedSlotSingleChoice)); err != nil {
			return ErrAccordEvidence
		}
		return nil
	case sealedCheckStandaloneVetoOpening:
		if !verifySealedDissentOpening(t.pub, t.ct, t.dissentRandomness) {
			return ErrAccordEquivocation
		}
		return nil
	default:
		return ErrAccordEvidence
	}
}

// replaySealedAccordBundle replays a BallotPrivacySealedPaillier AccordBundle
// while parallelizing all sealed vote/veto CDS94 proofs across events and all
// resolve homomorphic aggregates + GMR VerifyEqual proofs across cores,
// preserving exact sequential error determinism.
func replaySealedAccordBundle(a *Accord, bundle AccordBundle, expectedHead string, workers int) (*Accord, error) {
	return replaySealedAccordEvents(a, bundle.Events, expectedHead, workers)
}

func replaySealedAccordEvents(a *Accord, events []AccordEvent, expectedHead string, workers int) (*Accord, error) {
	if resolveSealedWorkers(len(events), workers) <= 1 {
		for _, e := range events {
			before := len(a.events)
			head, err := a.applyWithOptions(e.Command, e.Signature, e.Command.Height, 1, nil)
			if err != nil {
				return nil, err
			}
			if head != e.ReceiptHash || len(a.events) != before+1 {
				return nil, ErrAccordStale
			}
		}
		if a.view.Head != expectedHead {
			return nil, ErrAccordStale
		}
		return a, nil
	}

	var deferred []sealedCheckTask
	var fastErr error
	resolveStart := len(events)

	for evIdx, e := range events {
		if e.Command.Action == "resolve" {
			resolveStart = evIdx
			break
		}
		before := len(a.events)
		head, err := a.applyWithOptions(e.Command, e.Signature, e.Command.Height, workers, &deferred)
		if err != nil {
			fastErr = err
			break
		}
		if head != e.ReceiptHash || len(a.events) != before+1 {
			fastErr = ErrAccordStale
			break
		}
	}

	if len(deferred) > 0 {
		seqInner := resolveSealedWorkers(len(deferred), workers) >= 4
		if err := runParallelOrdered(len(deferred), workers, func(i int) error {
			return deferred[i].run(seqInner)
		}); err != nil {
			return nil, err
		}
	}
	if fastErr != nil {
		return nil, fastErr
	}

	for evIdx := resolveStart; evIdx < len(events); evIdx++ {
		e := events[evIdx]
		before := len(a.events)
		head, err := a.applyWithOptions(e.Command, e.Signature, e.Command.Height, workers, nil)
		if err != nil {
			return nil, err
		}
		if head != e.ReceiptHash || len(a.events) != before+1 {
			return nil, ErrAccordStale
		}
	}
	if a.view.Head != expectedHead {
		return nil, ErrAccordStale
	}
	return a, nil
}

func (a *Accord) verifySealedVetoConsistency(v AccordView, actor, optionID string, dissentRand []byte, deferred *[]sealedCheckTask) error {
	var priorBallot *RecordedSealedBallot
	for i := range v.SealedBallots {
		if v.SealedBallots[i].Actor == actor {
			priorBallot = &v.SealedBallots[i]
			break
		}
	}
	if priorBallot == nil {
		if len(dissentRand) != 0 {
			return ErrAccordSpec
		}
		return nil
	}
	if len(dissentRand) == 0 {
		return ErrAccordEquivocation
	}
	pub, err := a.sealedPublicKey()
	if err != nil {
		return ErrAccordSpec
	}
	for _, ob := range priorBallot.Options {
		if ob.OptionID == optionID {
			if deferred != nil {
				*deferred = append(*deferred, sealedCheckTask{
					kind:              sealedCheckStandaloneVetoOpening,
					pub:               pub,
					ct:                slices.Clone(ob.DissentCT),
					dissentRandomness: slices.Clone(dissentRand),
				})
				return nil
			}
			if !verifySealedDissentOpening(pub, ob.DissentCT, dissentRand) {
				return ErrAccordEquivocation
			}
			return nil
		}
	}
	return ErrAccordEquivocation
}

func (a *Accord) applySealedVoteWithOptions(v *AccordView, cmd AccordCommand, grant AccordRoleGrant, height uint64, receipt string, workers int, deferred *[]sealedCheckTask) error {
	vp := cmd.Vote
	if vp.Sealed == nil || vp.OptionID != "" || vp.Position != "" {
		return ErrAccordSpec
	}
	if vp.RationaleHash != "" && vp.RationaleHash != vp.Sealed.RationaleHash {
		return ErrAccordSpec
	}
	if !protocolHash(vp.Sealed.RationaleHash) {
		return ErrAccordSpec
	}
	for _, existing := range v.SealedBallots {
		if existing.Actor == cmd.Actor {
			return ErrAccordEquivocation
		}
	}
	if len(vp.Sealed.Options) != len(v.Options) {
		return ErrAccordSpec
	}
	for i, ro := range v.Options {
		if vp.Sealed.Options[i].OptionID != ro.Option.ID {
			return ErrAccordSpec
		}
	}
	if a.spec.Rules.BallotMode != BallotSingleChoice && len(vp.Sealed.SingleChoiceProof) != 0 {
		return ErrAccordSpec
	}

	pub, err := a.sealedPublicKey()
	if err != nil {
		return ErrAccordSpec
	}

	vetoedByActor := make(map[string]bool)
	for _, vt := range v.Vetoes {
		if vt.Actor == cmd.Actor {
			vetoedByActor[vt.OptionID] = true
		}
	}

	recordedOpts := make([]RecordedSealedOption, len(vp.Sealed.Options))
	tasks := make([]sealedCheckTask, 0, len(vp.Sealed.Options)*4+1)
	var allApproveCTs [][]byte
	if a.spec.Rules.BallotMode == BallotSingleChoice {
		allApproveCTs = make([][]byte, len(vp.Sealed.Options))
	}

	for i, ob := range vp.Sealed.Options {
		vetoed := vetoedByActor[ob.OptionID]
		if vetoed || len(ob.DissentRandomness) != 0 {
			tasks = append(tasks, sealedCheckTask{
				kind:              sealedCheckVetoOpening,
				pub:               pub,
				vetoed:            vetoed,
				ct:                ob.DissentCT,
				dissentRandomness: ob.DissentRandomness,
			})
		}
		tasks = append(tasks,
			sealedCheckTask{
				kind:     sealedCheckBitProof,
				pub:      pub,
				accordID: v.ID,
				actor:    cmd.Actor,
				optionID: ob.OptionID,
				slotKind: sealedSlotApprove,
				ct:       ob.ApproveCT,
				proof:    ob.ApproveProof,
			},
			sealedCheckTask{
				kind:     sealedCheckBitProof,
				pub:      pub,
				accordID: v.ID,
				actor:    cmd.Actor,
				optionID: ob.OptionID,
				slotKind: sealedSlotDissent,
				ct:       ob.DissentCT,
				proof:    ob.DissentProof,
			},
			sealedCheckTask{
				kind:     sealedCheckExclusiveProof,
				pub:      pub,
				accordID: v.ID,
				actor:    cmd.Actor,
				optionID: ob.OptionID,
				ct:       ob.ApproveCT,
				ct2:      ob.DissentCT,
				proof:    ob.ExclusiveProof,
			},
		)
		if a.spec.Rules.BallotMode == BallotSingleChoice {
			allApproveCTs[i] = ob.ApproveCT
		}
		recordedOpts[i] = RecordedSealedOption{
			OptionID:  ob.OptionID,
			ApproveCT: slices.Clone(ob.ApproveCT),
			DissentCT: slices.Clone(ob.DissentCT),
		}
	}

	if a.spec.Rules.BallotMode == BallotSingleChoice {
		tasks = append(tasks, sealedCheckTask{
			kind:          sealedCheckSingleChoiceProof,
			pub:           pub,
			accordID:      v.ID,
			actor:         cmd.Actor,
			proof:         vp.Sealed.SingleChoiceProof,
			allApproveCTs: allApproveCTs,
		})
	}

	if deferred != nil {
		*deferred = append(*deferred, tasks...)
	} else {
		seqInner := resolveSealedWorkers(len(tasks), workers) >= 4
		if err := runParallelOrdered(len(tasks), workers, func(i int) error {
			return tasks[i].run(seqInner)
		}); err != nil {
			return err
		}
	}

	var roles []string
	if len(grant.DomainRoles) > 0 {
		roles = slices.Clone(grant.DomainRoles)
		slices.Sort(roles)
	}
	v.SealedBallots = append(v.SealedBallots, RecordedSealedBallot{
		Actor:         cmd.Actor,
		GrantID:       cmd.GrantID,
		Weight:        grant.Weight,
		DomainRoles:   roles,
		Options:       recordedOpts,
		RationaleHash: vp.Sealed.RationaleHash,
		Height:        height,
		ReceiptHash:   receipt,
	})
	sortRecordedSealedBallots(v.SealedBallots)
	return nil
}

type sealedOptionAggregates struct {
	optionID        string
	approveCountCT  []byte
	approveWeightCT []byte
	dissentCountCT  []byte
	dissentWeightCT []byte
	requiredRoles   []RoleRequirement
	roleCountCT     map[string][]byte
	roleWeightCT    map[string][]byte
}

func computeSealedAggregates(spec AccordSpec, view AccordView) ([]sealedOptionAggregates, error) {
	pub, err := he.FromPublic(spec.SealedTally.PublicKey)
	if err != nil {
		return nil, ErrAccordSpec
	}
	return computeSealedAggregatesWithPub(spec, view, pub, 0)
}

func computeSealedAggregatesWithPub(spec AccordSpec, view AccordView, pub *he.Paillier, workers int) ([]sealedOptionAggregates, error) {
	numOpts := len(view.Options)
	aggs := make([]sealedOptionAggregates, numOpts)
	for i, ro := range view.Options {
		reqs := mergeMandatoryRoles(spec.Rules.MandatoryRoles, ro.Option.ExtraMandatoryRoles)
		rc := make(map[string][]byte, len(reqs))
		rw := make(map[string][]byte, len(reqs))
		for _, r := range reqs {
			rc[r.Role] = []byte{1}
			rw[r.Role] = []byte{1}
		}
		aggs[i] = sealedOptionAggregates{
			optionID:        ro.Option.ID,
			approveCountCT:  []byte{1},
			approveWeightCT: []byte{1},
			dissentCountCT:  []byte{1},
			dissentWeightCT: []byte{1},
			requiredRoles:   reqs,
			roleCountCT:     rc,
			roleWeightCT:    rw,
		}
	}

	numBallots := len(view.SealedBallots)
	if numBallots == 0 || numOpts == 0 {
		return aggs, nil
	}
	for _, ballot := range view.SealedBallots {
		if len(ballot.Options) != numOpts {
			return nil, ErrAccordEvidence
		}
		for i, ob := range ballot.Options {
			if ob.OptionID != aggs[i].optionID {
				return nil, ErrAccordEvidence
			}
		}
	}

	aggregateRange := func(optIdx int, ballots []RecordedSealedBallot, reqs []RoleRequirement) (sealedOptionAggregates, error) {
		rc := make(map[string][]byte, len(reqs))
		rw := make(map[string][]byte, len(reqs))
		for _, r := range reqs {
			rc[r.Role] = []byte{1}
			rw[r.Role] = []byte{1}
		}
		out := sealedOptionAggregates{
			optionID:        aggs[optIdx].optionID,
			approveCountCT:  []byte{1},
			approveWeightCT: []byte{1},
			dissentCountCT:  []byte{1},
			dissentWeightCT: []byte{1},
			requiredRoles:   reqs,
			roleCountCT:     rc,
			roleWeightCT:    rw,
		}
		var err error
		for _, ballot := range ballots {
			ob := ballot.Options[optIdx]
			out.approveCountCT, err = pub.Add(out.approveCountCT, ob.ApproveCT)
			if err != nil {
				return sealedOptionAggregates{}, ErrAccordEvidence
			}
			wApproveCT, err := pub.Scale(ob.ApproveCT, ballot.Weight)
			if err != nil {
				return sealedOptionAggregates{}, ErrAccordEvidence
			}
			out.approveWeightCT, err = pub.Add(out.approveWeightCT, wApproveCT)
			if err != nil {
				return sealedOptionAggregates{}, ErrAccordEvidence
			}

			out.dissentCountCT, err = pub.Add(out.dissentCountCT, ob.DissentCT)
			if err != nil {
				return sealedOptionAggregates{}, ErrAccordEvidence
			}
			wDissentCT, err := pub.Scale(ob.DissentCT, ballot.Weight)
			if err != nil {
				return sealedOptionAggregates{}, ErrAccordEvidence
			}
			out.dissentWeightCT, err = pub.Add(out.dissentWeightCT, wDissentCT)
			if err != nil {
				return sealedOptionAggregates{}, ErrAccordEvidence
			}

			for _, req := range reqs {
				if slices.Contains(ballot.DomainRoles, req.Role) {
					out.roleCountCT[req.Role], err = pub.Add(out.roleCountCT[req.Role], ob.ApproveCT)
					if err != nil {
						return sealedOptionAggregates{}, ErrAccordEvidence
					}
					out.roleWeightCT[req.Role], err = pub.Add(out.roleWeightCT[req.Role], wApproveCT)
					if err != nil {
						return sealedOptionAggregates{}, ErrAccordEvidence
					}
				}
			}
		}
		return out, nil
	}

	targetWorkers := resolveSealedWorkers(numOpts*numBallots, workers)
	chunksPerOpt := 1
	if targetWorkers > 1 && numBallots >= 8 && numOpts < targetWorkers {
		chunksPerOpt = (targetWorkers + numOpts - 1) / numOpts
		if maxChunks := numBallots / 4; chunksPerOpt > maxChunks {
			chunksPerOpt = maxChunks
		}
		if chunksPerOpt < 1 {
			chunksPerOpt = 1
		}
	}

	if chunksPerOpt == 1 {
		if err := runParallelOrdered(numOpts, workers, func(optIdx int) error {
			res, err := aggregateRange(optIdx, view.SealedBallots, aggs[optIdx].requiredRoles)
			if err != nil {
				return err
			}
			aggs[optIdx] = res
			return nil
		}); err != nil {
			return nil, err
		}
		return aggs, nil
	}

	totalTasks := numOpts * chunksPerOpt
	partials := make([]sealedOptionAggregates, totalTasks)
	if err := runParallelOrdered(totalTasks, workers, func(taskIdx int) error {
		optIdx := taskIdx / chunksPerOpt
		chunkIdx := taskIdx % chunksPerOpt
		start := (chunkIdx * numBallots) / chunksPerOpt
		end := ((chunkIdx + 1) * numBallots) / chunksPerOpt
		res, err := aggregateRange(optIdx, view.SealedBallots[start:end], aggs[optIdx].requiredRoles)
		if err != nil {
			return err
		}
		partials[taskIdx] = res
		return nil
	}); err != nil {
		return nil, err
	}

	for optIdx := 0; optIdx < numOpts; optIdx++ {
		agg := &aggs[optIdx]
		for chunkIdx := 0; chunkIdx < chunksPerOpt; chunkIdx++ {
			part := partials[optIdx*chunksPerOpt+chunkIdx]
			var err error
			if agg.approveCountCT, err = pub.Add(agg.approveCountCT, part.approveCountCT); err != nil {
				return nil, ErrAccordEvidence
			}
			if agg.approveWeightCT, err = pub.Add(agg.approveWeightCT, part.approveWeightCT); err != nil {
				return nil, ErrAccordEvidence
			}
			if agg.dissentCountCT, err = pub.Add(agg.dissentCountCT, part.dissentCountCT); err != nil {
				return nil, ErrAccordEvidence
			}
			if agg.dissentWeightCT, err = pub.Add(agg.dissentWeightCT, part.dissentWeightCT); err != nil {
				return nil, ErrAccordEvidence
			}
			for _, req := range agg.requiredRoles {
				if agg.roleCountCT[req.Role], err = pub.Add(agg.roleCountCT[req.Role], part.roleCountCT[req.Role]); err != nil {
					return nil, ErrAccordEvidence
				}
				if agg.roleWeightCT[req.Role], err = pub.Add(agg.roleWeightCT[req.Role], part.roleWeightCT[req.Role]); err != nil {
					return nil, ErrAccordEvidence
				}
			}
		}
	}

	return aggs, nil
}

func computeSealedParticipation(ballots []RecordedSealedBallot) (count uint64, weight uint64) {
	seen := make(map[string]struct{}, len(ballots))
	for _, b := range ballots {
		if _, ok := seen[b.Actor]; !ok {
			seen[b.Actor] = struct{}{}
			count++
			weight += b.Weight
		}
	}
	return count, weight
}

func (a *Accord) applySealedResolveWithWorkers(view AccordView, cmd AccordCommand, height uint64, workers int) (AccordOutcome, error) {
	if a.spec.SealedTally == nil || cmd.Actor != a.spec.SealedTally.TallyAuthority {
		return AccordOutcome{}, ErrAccordAuthority
	}
	st := cmd.Resolve.SealedTally
	if st == nil || len(st.Options) != len(view.Options) {
		return AccordOutcome{}, ErrAccordEvidence
	}

	pub, err := a.sealedPublicKey()
	if err != nil {
		return AccordOutcome{}, ErrAccordEvidence
	}
	aggs, err := computeSealedAggregatesWithPub(a.spec, view, pub, workers)
	if err != nil {
		return AccordOutcome{}, err
	}

	partCount, partWeight := computeSealedParticipation(view.SealedBallots)
	facts := factsMapFromSlice(view.Evidence)
	vetoesByOption := make(map[string][]RecordedVeto, len(view.Options))
	for _, vt := range view.Vetoes {
		vetoesByOption[vt.OptionID] = append(vetoesByOption[vt.OptionID], vt)
	}

	type sealedTallyVerifyTask struct {
		ct    []byte
		val   uint64
		proof []byte
	}
	totalVerify := 0
	for i := range view.Options {
		totalVerify += 4 + 2*len(aggs[i].requiredRoles)
	}
	verifyTasks := make([]sealedTallyVerifyTask, 0, totalVerify)

	for i, ro := range view.Options {
		opt := ro.Option
		optProof := st.Options[i]
		agg := aggs[i]
		if optProof.OptionID != opt.ID {
			return AccordOutcome{}, ErrAccordEvidence
		}
		if optProof.ApproveCount > partCount || optProof.DissentCount > partCount ||
			optProof.ApproveCount > partCount-optProof.DissentCount ||
			optProof.ApproveWeight > partWeight || optProof.DissentWeight > partWeight ||
			optProof.ApproveWeight > partWeight-optProof.DissentWeight {
			return AccordOutcome{}, ErrAccordEvidence
		}
		if len(optProof.RoleTallies) != len(agg.requiredRoles) {
			return AccordOutcome{}, ErrAccordEvidence
		}
		verifyTasks = append(verifyTasks,
			sealedTallyVerifyTask{ct: agg.approveCountCT, val: optProof.ApproveCount, proof: optProof.ApproveCountProof},
			sealedTallyVerifyTask{ct: agg.approveWeightCT, val: optProof.ApproveWeight, proof: optProof.ApproveWeightProof},
			sealedTallyVerifyTask{ct: agg.dissentCountCT, val: optProof.DissentCount, proof: optProof.DissentCountProof},
			sealedTallyVerifyTask{ct: agg.dissentWeightCT, val: optProof.DissentWeight, proof: optProof.DissentWeightProof},
		)
		for j, req := range agg.requiredRoles {
			rt := optProof.RoleTallies[j]
			if rt.Role != req.Role || rt.ApproveCount > optProof.ApproveCount || rt.ApproveWeight > optProof.ApproveWeight {
				return AccordOutcome{}, ErrAccordEvidence
			}
			verifyTasks = append(verifyTasks,
				sealedTallyVerifyTask{ct: agg.roleCountCT[req.Role], val: rt.ApproveCount, proof: rt.ApproveCountProof},
				sealedTallyVerifyTask{ct: agg.roleWeightCT[req.Role], val: rt.ApproveWeight, proof: rt.ApproveWeightProof},
			)
		}
	}

	seqInner := resolveSealedWorkers(len(verifyTasks), workers) >= 4
	if err := runParallelOrdered(len(verifyTasks), workers, func(idx int) error {
		task := verifyTasks[idx]
		var ok bool
		var err error
		if seqInner {
			ok, err = pub.VerifyEqualSeq(task.ct, new(big.Int).SetUint64(task.val), task.proof)
		} else {
			ok, err = pub.VerifyEqual(task.ct, new(big.Int).SetUint64(task.val), task.proof)
		}
		if err != nil || !ok {
			return ErrAccordEvidence
		}
		return nil
	}); err != nil {
		return AccordOutcome{}, err
	}

	tallies := make([]OptionTally, len(view.Options))
	passedWithoutVeto := make(map[string]bool, len(view.Options))

	for i, ro := range view.Options {
		opt := ro.Option
		optProof := st.Options[i]
		agg := aggs[i]

		var missingRoles []string
		for j, req := range agg.requiredRoles {
			rt := optProof.RoleTallies[j]
			if rt.ApproveCount < req.MinApprovals || rt.ApproveWeight < req.MinWeight {
				missingRoles = append(missingRoles, req.Role)
			}
		}
		slices.Sort(missingRoles)

		gs := evaluateOptionGuard(opt, facts)
		tally := OptionTally{
			OptionID:             opt.ID,
			Priority:             opt.Priority,
			GuardPassed:          gs.Passed,
			SatisfiedEvidenceIDs: gs.SatisfiedEvidenceIDs,
			FailedPredicates:     gs.FailedPredicates,
			ApproveCount:         optProof.ApproveCount,
			ApproveWeight:        optProof.ApproveWeight,
			DissentCount:         optProof.DissentCount,
			DissentWeight:        optProof.DissentWeight,
			MissingRoles:         missingRoles,
		}
		finalized, nonVetoOK := finalizeOptionTally(tally, vetoesByOption[opt.ID], a.spec.Rules)
		passedWithoutVeto[opt.ID] = nonVetoOK
		tallies[i] = finalized
	}

	return evaluateAccordOutcomeFromTallies(a.spec, view, partCount, partWeight, tallies, passedWithoutVeto, cmd.Actor, height, cmd.Resolve.ReasonHash), nil
}

func sortRecordedSealedBallots(ballots []RecordedSealedBallot) {
	slices.SortFunc(ballots, func(a, b RecordedSealedBallot) int {
		return strings.Compare(a.Actor, b.Actor)
	})
}

func validSealedTallyConfigStrings(cfg *SealedTallyConfig) bool {
	if cfg == nil {
		return true
	}
	return validUTF8NoControl(cfg.TallyAuthority)
}

func validSealedBallotStrings(s *SealedBallotPayload) bool {
	if s == nil {
		return true
	}
	if !validUTF8NoControl(s.RationaleHash) {
		return false
	}
	for _, ob := range s.Options {
		if !validUTF8NoControl(ob.OptionID) {
			return false
		}
	}
	return true
}

func validSealedTallyProofStrings(p *SealedTallyProof) bool {
	if p == nil {
		return true
	}
	for _, opt := range p.Options {
		if !validUTF8NoControl(opt.OptionID) {
			return false
		}
		for _, rt := range opt.RoleTallies {
			if !validUTF8NoControl(rt.Role) {
				return false
			}
		}
	}
	return true
}

func cloneSealedTallyConfig(cfg *SealedTallyConfig) *SealedTallyConfig {
	if cfg == nil {
		return nil
	}
	out := *cfg
	out.PublicKey = slices.Clone(cfg.PublicKey)
	return &out
}

func cloneSealedBallotPayload(s *SealedBallotPayload) *SealedBallotPayload {
	if s == nil {
		return nil
	}
	out := *s
	out.SingleChoiceProof = slices.Clone(s.SingleChoiceProof)
	if s.Options != nil {
		out.Options = make([]SealedOptionBallot, len(s.Options))
		for i, ob := range s.Options {
			out.Options[i] = SealedOptionBallot{
				OptionID:          ob.OptionID,
				ApproveCT:         slices.Clone(ob.ApproveCT),
				ApproveProof:      slices.Clone(ob.ApproveProof),
				DissentCT:         slices.Clone(ob.DissentCT),
				DissentProof:      slices.Clone(ob.DissentProof),
				ExclusiveProof:    slices.Clone(ob.ExclusiveProof),
				DissentRandomness: slices.Clone(ob.DissentRandomness),
			}
		}
	}
	return &out
}

func cloneSealedTallyProof(p *SealedTallyProof) *SealedTallyProof {
	if p == nil {
		return nil
	}
	var out SealedTallyProof
	if p.Options != nil {
		out.Options = make([]SealedOptionTallyProof, len(p.Options))
		for i, opt := range p.Options {
			co := SealedOptionTallyProof{
				OptionID:           opt.OptionID,
				ApproveCount:       opt.ApproveCount,
				ApproveCountProof:  slices.Clone(opt.ApproveCountProof),
				ApproveWeight:      opt.ApproveWeight,
				ApproveWeightProof: slices.Clone(opt.ApproveWeightProof),
				DissentCount:       opt.DissentCount,
				DissentCountProof:  slices.Clone(opt.DissentCountProof),
				DissentWeight:      opt.DissentWeight,
				DissentWeightProof: slices.Clone(opt.DissentWeightProof),
			}
			if opt.RoleTallies != nil {
				co.RoleTallies = make([]SealedRoleTallyProof, len(opt.RoleTallies))
				for j, rt := range opt.RoleTallies {
					co.RoleTallies[j] = SealedRoleTallyProof{
						Role:               rt.Role,
						ApproveCount:       rt.ApproveCount,
						ApproveCountProof:  slices.Clone(rt.ApproveCountProof),
						ApproveWeight:      rt.ApproveWeight,
						ApproveWeightProof: slices.Clone(rt.ApproveWeightProof),
					}
				}
			}
			out.Options[i] = co
		}
	}
	return &out
}

func cloneRecordedSealedBallots(ballots []RecordedSealedBallot) []RecordedSealedBallot {
	if len(ballots) == 0 {
		return nil
	}
	out := make([]RecordedSealedBallot, len(ballots))
	for i, b := range ballots {
		cb := RecordedSealedBallot{
			Actor:         b.Actor,
			GrantID:       b.GrantID,
			Weight:        b.Weight,
			DomainRoles:   cloneNonEmptyStrings(b.DomainRoles),
			RationaleHash: b.RationaleHash,
			Height:        b.Height,
			ReceiptHash:   b.ReceiptHash,
		}
		if len(b.Options) > 0 {
			cb.Options = make([]RecordedSealedOption, len(b.Options))
			for j, ob := range b.Options {
				cb.Options[j] = RecordedSealedOption{
					OptionID:  ob.OptionID,
					ApproveCT: slices.Clone(ob.ApproveCT),
					DissentCT: slices.Clone(ob.DissentCT),
				}
			}
		}
		out[i] = cb
	}
	return out
}
