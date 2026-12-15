package consequence

import "errors"

// ErrDominated means a feasible alternative reduces at least one cost
// without increasing any other cost.
var ErrDominated = errors.New("consequence: chosen alternative is dominated")

// CheckTradeoff returns the first row dominating the chosen row and
// ErrDominated, or -1 and nil if the choice is Pareto efficient. Smaller
// costs are better. Equal and incomparable rows carry no implied preference.
//
// The pinned reducer must compute all feasible rows and their costs itself.
// The agent supplies only the choice. The matrix is limited to MaxSteps
// alternatives and MaxPayload bytes of uint64 values.
func CheckTradeoff(chosen int, costs [][]uint64) (int, error) {
	if chosen < 0 || chosen >= len(costs) || len(costs[0]) == 0 {
		return -1, ErrInvalid
	}
	if len(costs) > MaxSteps || len(costs[0]) > MaxPayload/8/len(costs) {
		return -1, ErrLimit
	}
	// Validate every row before accepting even the first witness.
	for _, row := range costs {
		if len(row) != len(costs[0]) {
			return -1, ErrInvalid
		}
	}
	selected := costs[chosen]
	for i, row := range costs {
		better := false
		for j, cost := range row {
			if cost > selected[j] {
				better = false
				break
			}
			if cost < selected[j] {
				better = true
			}
		}
		if better {
			return i, ErrDominated
		}
	}
	return -1, nil
}
