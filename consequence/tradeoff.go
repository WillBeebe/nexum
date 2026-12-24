package consequence

import (
	"errors"

	"github.com/WillBeebe/nexum/v3/consequence/internal/consequencecore"
)

// ErrDominated means a feasible alternative reduces at least one cost
// without increasing any other cost.
var ErrDominated = errors.New("consequence: chosen alternative is dominated")

const tradeoffChunkSize = 256

// CheckTradeoff returns the first row dominating the chosen row and
// ErrDominated, or -1 and nil if the choice is Pareto efficient. Smaller
// costs are better. Equal and incomparable rows carry no implied preference.
//
// The pinned reducer must compute all feasible rows and their costs itself.
// The agent supplies only the choice. The matrix is limited to MaxSteps
// alternatives and MaxPayload bytes of uint64 values.
func CheckTradeoff(chosen int, costs [][]uint64) (int, error) {
	firstCols := 0
	if len(costs) > 0 {
		firstCols = len(costs[0])
	}
	allMatch := true
	for _, row := range costs {
		if len(row) != firstCols {
			allMatch = false
			break
		}
	}
	bRes, err := consequencecore.TryCheckTradeoffBounds(int64(chosen), int64(len(costs)), int64(firstCols), allMatch)
	if err != nil {
		return -1, ErrInvalid
	}
	if !bRes.Ok {
		return -1, mapErr(bRes.Err)
	}
	selected := costs[chosen]
	for i, row := range costs {
		better, worse := false, false
		for off := 0; off < len(row); off += tradeoffChunkSize {
			end := min(off+tradeoffChunkSize, len(row))
			cRes, err := consequencecore.TryCheckTradeoffChunk(selected[off:end], row[off:end], better, worse)
			if err != nil || !cRes.Ok {
				return -1, ErrInvalid
			}
			better, worse = cRes.Val.F0, cRes.Val.F1
			if worse {
				break
			}
		}
		if better && !worse {
			return i, ErrDominated
		}
	}
	return -1, nil
}
