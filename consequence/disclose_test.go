package consequence

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func TestDisclosureOnlyOpensFinalState(t *testing.T) {
	f := fresh(t)
	// Equal states at consecutive heads still have independent openings.
	reduce := func(_, _, _ []byte) ([]byte, error) { return []byte("full"), nil }
	var steps []Step
	var previous Disclosure
	var head string
	for i := 0; i < 2; i++ {
		st, _, err := Append(f.s, steps, head, f.initial, f.key, f.actor, f.observer, f.action, f.evidence, reduce)
		check(t, err)
		steps = append(steps, st)
		head = st.Outcome.ID()
		d, err := Disclose(f.s, steps, head, f.initial, f.key, reduce)
		check(t, err)
		if !bytes.Equal(d.State, []byte("full")) || len(d.Salt) != saltSize || stateCommit(d.Salt, d.State) != st.After {
			t.Fatal("wrong state or opening")
		}
		if bytes.Contains(d.Salt[:cap(d.Salt)], f.evidence) {
			t.Fatal("salt slice exposes private evidence")
		}
		raw, err := json.Marshal(d)
		check(t, err)
		var fields map[string][]byte
		check(t, json.Unmarshal(raw, &fields))
		if len(fields) != 2 || !bytes.Equal(fields["state"], d.State) || !bytes.Equal(fields["salt"], d.Salt) {
			t.Fatal("unexpected disclosure payload")
		}
		var public Disclosure
		check(t, json.Unmarshal(raw, &public))
		check(t, VerifyDisclosure(f.s, steps, head, public))
		if i == 1 {
			if !errors.Is(VerifyDisclosure(f.s, steps, head, previous), ErrInvalid) {
				t.Fatal("accepted opening from earlier head")
			}
			if !errors.Is(VerifyDisclosure(f.s, steps[:1], head, previous), ErrStale) {
				t.Fatal("accepted truncated history")
			}
		}
		previous = d
	}
	steps[0].ActionBox[0] ^= 1
	if !errors.Is(VerifyDisclosure(f.s, steps, head, previous), ErrInvalid) {
		t.Fatal("accepted modified prefix")
	}
}

func TestVerifyDisclosureRejectsTamperingAndInvalidLengths(t *testing.T) {
	f := fresh(t)
	steps := []Step{f.step(t)}
	head := steps[0].Outcome.ID()
	d, err := Disclose(f.s, steps, head, f.initial, f.key, logResult)
	check(t, err)
	state, salt := bytes.Clone(d.State), bytes.Clone(d.Salt)
	state[0] ^= 1
	salt[0] ^= 1
	for _, tc := range []struct {
		name string
		d    Disclosure
		want error
	}{
		{"tampered state", Disclosure{state, d.Salt}, ErrInvalid},
		{"tampered salt", Disclosure{d.State, salt}, ErrInvalid},
		{"empty state", Disclosure{nil, d.Salt}, ErrInvalid},
		{"large state", Disclosure{make([]byte, MaxPayload+1), d.Salt}, ErrLimit},
		{"short salt", Disclosure{d.State, d.Salt[:saltSize-1]}, ErrInvalid},
		{"long salt", Disclosure{d.State, make([]byte, saltSize+1)}, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyDisclosure(f.s, steps, head, tc.d); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	if !errors.Is(VerifyDisclosure(f.s, nil, "", d), ErrInvalid) {
		t.Fatal("accepted unsigned initial state")
	}
	wrong := f.s
	wrong.Policy = f.s.Initial
	if !errors.Is(VerifyDisclosure(wrong, steps, head, d), ErrInvalid) {
		t.Fatal("accepted different policy")
	}
	if !errors.Is(VerifyDisclosure(f.s, steps, "", d), ErrStale) {
		t.Fatal("accepted missing head")
	}
}

func TestDiscloseRequiresAuthenticatedReplay(t *testing.T) {
	f := fresh(t)
	first := f.step(t)
	steps := []Step{first, f.step(t, first)}
	head := steps[1].Outcome.ID()
	badKey := bytes.Clone(f.key)
	badKey[0] ^= 1
	wrong := func(_, _, _ []byte) ([]byte, error) { return []byte("different"), nil }
	for _, tc := range []struct {
		name   string
		steps  []Step
		head   string
		key    []byte
		reduce Reduce
		want   error
	}{
		{"empty", nil, "", f.key, logResult, ErrInvalid},
		{"wrong key", steps, head, badKey, logResult, ErrInvalid},
		{"wrong reducer", steps, head, f.key, wrong, ErrInvalid},
		{"stale", steps, first.Outcome.ID(), f.key, logResult, ErrStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := Disclose(f.s, tc.steps, tc.head, f.initial, tc.key, tc.reduce)
			if !errors.Is(err, tc.want) || d.State != nil || d.Salt != nil {
				t.Fatalf("expected empty disclosure and %v, got lengths %d, %d and %v", tc.want, len(d.State), len(d.Salt), err)
			}
		})
	}
}
