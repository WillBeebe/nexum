package consequence

import "bytes"

// Disclosure opens one signed final state commitment. State is the complete
// reducer output, including any private data the reducer retained in it.
type Disclosure struct {
	State []byte `json:"state"`
	Salt  []byte `json:"salt"`
}

// Disclose authenticates and replays a nonempty pinned history, then returns
// the final state and its salt. An empty history has no signed outcome to open.
func Disclose(s Spec, steps []Step, head string, initial, key []byte, reduce Reduce) (Disclosure, error) {
	r, err := restore(s, steps, head, initial, key, reduce)
	if err != nil {
		return Disclosure{}, err
	}
	if r.count == 0 {
		return Disclosure{}, ErrInvalid
	}
	// Replay discards each salt. Reopen just the last box, keeping the
	// private evidence out of the returned slice's backing array.
	last := steps[r.count-1]
	raw, err := r.aead.Open(nil, nil, last.EvidenceBox, []byte(last.Outcome.Record.Scope))
	if err != nil || len(raw) <= saltSize {
		return Disclosure{}, ErrInvalid
	}
	salt := bytes.Clone(raw[:saltSize])
	clear(raw)
	return Disclosure{State: r.stateBytes, Salt: salt}, nil
}

// VerifyDisclosure checks the signed history against an independently pinned
// spec and head, then checks the disclosed bytes against the final commitment.
// It needs no key. Only Replay can check the policy against the sealed inputs.
func VerifyDisclosure(s Spec, steps []Step, head string, d Disclosure) error {
	if len(d.State) > MaxPayload {
		return ErrLimit
	}
	if len(d.State) == 0 || len(d.Salt) != saltSize {
		return ErrInvalid
	}
	f, err := verify(s, steps, head)
	if err != nil {
		return err
	}
	if f.count == 0 || stateCommit(d.Salt, d.State) != f.state {
		return ErrInvalid
	}
	return nil
}
