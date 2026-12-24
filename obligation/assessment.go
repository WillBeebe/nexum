package obligation

import (
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation/internal/obligationcore"
)

// Assess opens two nex.Hash(string) commitments locally. Use AssessCommitted
// for structured tasks, private salted commitments or binary artifacts.
func Assess(s Spec, entries []Entry, head, duty, policy, terms, work string, check func(terms, work string) (bool, error)) (Action, error) {
	ok, err := obligationcore.TryCheckAssessPre(true, true, check != nil, utf8.ValidString(terms), utf8.ValidString(work))
	if err != nil || !ok {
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
	ok, err := obligationcore.TryCheckAssessPre(s.Referee != "", s.Policy == policy, check != nil, true, true)
	if err != nil || !ok {
		return Action{}, ErrInvalid
	}
	state, err := Verify(s, entries, head)
	if err != nil {
		return Action{}, err
	}
	d := state.Duties[duty]
	if ok, err := obligationcore.TryCheckAssessDuty(d.Status); err != nil || !ok {
		return Action{}, ErrInvalid
	}
	valid, err := check(d.Terms, d.Delivery)
	if err != nil {
		return Action{}, err
	}
	kind, err := obligationcore.TryAssessVerdictKind(valid)
	if err != nil {
		return Action{}, ErrInvalid
	}
	return Action{Kind: kind, Duty: duty, Basis: head, Evidence: assessmentEvidence(s.ID(), head, d, kind)}, nil
}

func assessmentEvidence(ledger, head string, d Duty, kind string) string {
	return nex.Hash([7]string{domain + "/assessment", ledger, head, d.ID, d.Terms, d.Delivery, kind})
}
