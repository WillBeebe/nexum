package obligation

import (
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
)

// Assess opens two nex.Hash(string) commitments locally. Use AssessCommitted
// for structured tasks, private salted commitments or binary artifacts.
func Assess(s Spec, entries []Entry, head, duty, policy, terms, work string, check func(terms, work string) (bool, error)) (Action, error) {
	if !utf8.ValidString(terms) || !utf8.ValidString(work) || check == nil {
		return Action{}, ErrInvalid
	}
	return AssessCommitted(s, entries, head, duty, policy, func(t, w string) (bool, error) {
		if t != nex.Hash(terms) || w != nex.Hash(work) {
			return false, ErrInvalid
		}
		return check(terms, work)
	})
}

// AssessCommitted checks the signed prefix and invokes the referee's
// independently pinned policy. The callback MUST verify the openings of
// both digests. Return an error for missing evidence or checker failure.
// Only (false, nil) means the verified delivery failed the actual test.
// Sign at this same head. The Basis binds this verdict to this attempt.
func AssessCommitted(s Spec, entries []Entry, head, duty, policy string, check func(termsDigest, workDigest string) (bool, error)) (Action, error) {
	if s.Referee == "" || s.Policy != policy || check == nil {
		return Action{}, ErrInvalid
	}
	state, err := Verify(s, entries, head)
	if err != nil {
		return Action{}, err
	}
	d := state.Duties[duty]
	if d.Status != Reviewed {
		return Action{}, ErrInvalid
	}
	valid, err := check(d.Terms, d.Delivery)
	if err != nil {
		return Action{}, err
	}
	kind := Fail
	if valid {
		kind = Pass
	}
	return Action{Kind: kind, Duty: duty, Basis: head, Evidence: assessmentEvidence(s.ID(), head, d, kind)}, nil
}

func assessmentEvidence(ledger, head string, d Duty, kind string) string {
	return nex.Hash([7]string{domain + "/assessment", ledger, head, d.ID, d.Terms, d.Delivery, kind})
}
