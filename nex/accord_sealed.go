package nex

import (
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

const (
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

// SealedOptionBallot carries one participant's encrypted {0,1} approve and
// dissent ciphertexts and CDS94 zero-knowledge proofs for a single option.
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
// all frozen options plus an optional single-choice sum proof.
type SealedBallotPayload struct {
	Options           []SealedOptionBallot `json:"options"`
	SingleChoiceProof []byte               `json:"single_choice_proof,omitempty"`
	RationaleHash     string               `json:"rationale_hash"`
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
// zero-knowledge equality proofs for every option in a two-phase sealed Accord.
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

// publicKeyBytes returns canonical public modulus bytes for internal equality
// validation without mutating the key's exposure state.
func (k *SealedTallyKey) publicKeyBytes() []byte {
	if k == nil || k.p == nil || k.p.IsWiped() {
		return nil
	}
	return k.p.N().Bytes()
}

// PublicKey marks k exposed and returns the canonical public Paillier modulus bytes.
func (k *SealedTallyKey) PublicKey() []byte {
	if k == nil || k.p == nil || k.p.IsWiped() {
		return nil
	}
	k.p.MarkExposed()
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
