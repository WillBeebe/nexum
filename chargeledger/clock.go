package chargeledger

import (
	"context"
	"time"
)

// RunHeightClock commits empty batches on host-supplied ticks so idle ledgers
// progress expirations. The tick timestamp is never a consensus input. Hosts
// must run exactly one clock per ledger; additional ticks mean extra heights.
// Pass time.NewTicker(...).C in a service, or an explicit channel in tests.
// A durable-store error stops the clock and is returned to the supervisor.
func (h *Host) RunHeightClock(ctx context.Context, ticks <-chan time.Time) error {
	if ticks == nil {
		return ErrCapacity
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-ticks:
			if !ok {
				return nil
			}
			if err := h.Advance(ctx); err != nil {
				return err
			}
		}
	}
}
