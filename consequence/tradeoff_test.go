package consequence

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

func TestCheckTradeoff(t *testing.T) {
	full := make([]uint64, MaxPayload/8)
	tooMany := make([][]uint64, MaxSteps+1)
	for i := range tooMany {
		tooMany[i] = []uint64{1}
	}
	for _, tc := range []struct {
		name   string
		chosen int
		costs  [][]uint64
		want   int
		err    error
	}{
		{"one feasible", 0, [][]uint64{{9}}, -1, nil},
		{"equal", 1, [][]uint64{{2, 5}, {2, 5}}, -1, nil},
		{"incomparable", 1, [][]uint64{{0, 3}, {1, 2}, {2, 0}}, -1, nil},
		{"first witness", 0, [][]uint64{{5, 7}, {5, 7}, {4, 7}, {0, 0}}, 2, ErrDominated},
		{"no overflow", 1, [][]uint64{{math.MaxUint64, 0}, {math.MaxUint64, math.MaxUint64}}, 0, ErrDominated},
		{"negative index", -1, [][]uint64{{1}}, -1, ErrInvalid},
		{"past end", 1, [][]uint64{{1}}, -1, ErrInvalid},
		{"empty", 0, nil, -1, ErrInvalid},
		{"no dimensions", 0, [][]uint64{nil}, -1, ErrInvalid},
		{"empty after witness", 1, [][]uint64{{0}, {1}, nil}, -1, ErrInvalid},
		{"ragged after witness", 1, [][]uint64{{0}, {1}, {2, 3}}, -1, ErrInvalid},
		{"too many rows", 0, tooMany, -1, ErrLimit},
		{"maximum payload", 0, [][]uint64{full}, -1, nil},
		{"excess total", 0, [][]uint64{full, full}, -1, ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CheckTradeoff(tc.chosen, tc.costs)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("got (%d, %v), want (%d, %v)", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestAppendRejectsDominatedChoiceAndPreservesHead(t *testing.T) {
	f := fresh(t)
	f.s.Policy = nex.Hash("day and night unmet demand v1")
	reduce := func(before, action, evidence []byte) ([]byte, error) {
		if len(action) != 1 || !bytes.Equal(evidence, []byte("three rooms available")) {
			return nil, ErrInvalid
		}
		// Unmet day and night demand for three feasible staffing plans.
		costs := [][]uint64{{0, 3}, {1, 3}, {1, 2}}
		if _, err := CheckTradeoff(int(action[0]), costs); err != nil {
			return nil, err
		}
		return append(before, action[0]), nil
	}
	plan := func(steps []Step, head string, choice byte) (Step, []byte, error) {
		return Append(f.s, steps, head, f.initial, f.key, f.actor, f.observer,
			[]byte{choice}, []byte("three rooms available"), reduce)
	}
	first, state, err := plan(nil, "", 0)
	check(t, err)
	steps, head := []Step{first}, first.Outcome.ID()
	rejected, next, err := plan(steps, head, 1)
	if !errors.Is(err, ErrDominated) || next != nil || rejected.After != "" || rejected.Outcome.Signature != nil {
		t.Fatal("dominated choice must fail without a signed outcome or new state")
	}
	replayed, err := Replay(f.s, steps, head, f.initial, f.key, reduce)
	check(t, err)
	if !bytes.Equal(replayed, state) {
		t.Fatal("rejection changed the previous state")
	}

	// One fewer unmet night request costs one unmet day request.
	second, _, err := plan(steps, head, 2)
	check(t, err)
	check(t, Verify(f.s, append(steps, second), second.Outcome.ID()))
}
