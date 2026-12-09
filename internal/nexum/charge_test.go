package nexum

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func codecFixture() ChargeCommand {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	other := make([]byte, 32)
	other[0] = 1
	peer := ed25519.NewKeyFromSeed(other)
	h := func(s string) ChargeHash { return ChargeDigest("test", []byte(s)) }
	terms := ChargeTerms{Version: 1, NetworkID: h("network"), Requester: ChargeParty(key.Public().(ed25519.PublicKey)), Worker: ChargeParty(peer.Public().(ed25519.PublicKey)), RequesterNonce: h("nonce"), ResourceID: h("unit"), Mode: ChargeVariable, Policy: WorkerMetered, MaxAmount: 100, ExpiresAtHeight: 10, WorkTermsHash: h("work")}
	c := ChargeCommand{Version: 1, NetworkID: terms.NetworkID, ChargeID: terms.ID(), RequestID: h("request"), Action: ChargeAuthorize, Terms: &terms}
	c.Sign(key)
	return c
}
func TestChargeCodecCanonical(t *testing.T) {
	c := codecFixture()
	raw, err := c.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeChargeCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	round, _ := decoded.MarshalBinary()
	if !bytes.Equal(round, raw) {
		t.Fatal("round trip")
	}
	for i := 0; i < len(raw); i++ {
		if _, err := DecodeChargeCommand(raw[:i]); err == nil {
			t.Fatalf("accepted prefix %d", i)
		}
	}
	if _, err := DecodeChargeCommand(append(raw, 0)); err == nil {
		t.Fatal("accepted trailing bytes")
	}
	if _, err := DecodeChargeCommand(bytes.Repeat([]byte{255}, 4096)); err == nil {
		t.Fatal("accepted oversized command")
	}
	if _, err := decoded.Authenticate(*decoded.Terms); err != nil {
		t.Fatal(err)
	}
	// Fixed vector pins domain separation, field ordering and algorithm.
	const want = "21784204663f4cbdd7b5d64cbf0ca51f555f906bedb4b40f1d552e3631559c5e"
	got := c.Terms.ID()
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("terms vector = %x", got)
	}
}
func TestChargeTermValidation(t *testing.T) {
	for name, mutate := range map[string]func(*ChargeTerms){"zero": func(t *ChargeTerms) { t.MaxAmount = 0 }, "overflow": func(t *ChargeTerms) { t.MaxAmount = 1 << 63 }, "policy": func(t *ChargeTerms) { t.Policy = 0 }, "mode": func(t *ChargeTerms) { t.Mode = 0 }, "identity": func(t *ChargeTerms) { t.Worker = "alias" }, "same": func(t *ChargeTerms) { t.Worker = t.Requester }, "version": func(t *ChargeTerms) { t.Version = 2 }} {
		t.Run(name, func(t *testing.T) {
			terms := *codecFixture().Terms
			mutate(&terms)
			if terms.Validate() == nil {
				t.Fatal("invalid terms accepted")
			}
		})
	}
}
func chargeParties() (ed25519.PrivateKey, ed25519.PrivateKey, ChargeTerms) {
	requester := ed25519.NewKeyFromSeed(make([]byte, 32))
	seed := make([]byte, 32)
	seed[0] = 1
	worker := ed25519.NewKeyFromSeed(seed)
	h := func(s string) ChargeHash { return ChargeDigest("test", []byte(s)) }
	terms := ChargeTerms{Version: 1, NetworkID: h("network"), Requester: ChargeParty(requester.Public().(ed25519.PublicKey)), Worker: ChargeParty(worker.Public().(ed25519.PublicKey)), RequesterNonce: h("nonce"), ResourceID: h("unit"), Mode: ChargeVariable, Policy: WorkerMetered, MaxAmount: 100, ExpiresAtHeight: 10, WorkTermsHash: h("work")}
	return requester, worker, terms
}
func reserveCharge(t *testing.T, mode ChargeMode) (Charge, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	requester, worker, terms := chargeParties()
	terms.Mode = mode
	auth := ChargeCommand{Version: 1, NetworkID: terms.NetworkID, ChargeID: terms.ID(), RequestID: ChargeDigest("test", []byte("request")), Action: ChargeAuthorize, Terms: &terms}
	if err := auth.Sign(requester); err != nil {
		t.Fatal(err)
	}
	reserved, err := TransitionCharge(nil, auth, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = reserved.Validate(); err != nil {
		t.Fatal(err)
	}
	return reserved, requester, worker
}
func consumeCommand(reserved Charge, worker ed25519.PrivateKey, amount uint64, height uint64) (Charge, error) {
	c := ChargeCommand{Version: 1, NetworkID: reserved.Terms.NetworkID, ChargeID: reserved.Terms.ID(), RequestID: ChargeDigest("test", []byte("capture")), ExpectedRevision: 1, Action: ChargeConsume, Amount: amount, Evidence: ChargeDigest("test", []byte("receipt"))}
	if err := c.Sign(worker); err != nil {
		return Charge{}, err
	}
	return TransitionCharge(&reserved, c, height)
}

func TestVariableZeroConsumeRemainsCanonical(t *testing.T) {
	reserved, _, worker := reserveCharge(t, ChargeVariable)
	c := ChargeCommand{Version: 1, NetworkID: reserved.Terms.NetworkID, ChargeID: reserved.Terms.ID(), RequestID: ChargeDigest("test", []byte("zero")), ExpectedRevision: 1, Action: ChargeConsume, Amount: 0, Evidence: ChargeDigest("test", []byte("receipt"))}
	if err := c.Sign(worker); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateShape(); err != nil {
		t.Fatal(err)
	}
	raw, err := c.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeChargeCommand(raw)
	if err != nil || decoded.Amount != 0 {
		t.Fatalf("zero capture rejected: %v", err)
	}
	round, err := decoded.MarshalBinary()
	if err != nil || !bytes.Equal(round, raw) {
		t.Fatal("zero capture encoding changed")
	}
}

func TestChargeClosureValidation(t *testing.T) {
	reserved, _, worker := reserveCharge(t, ChargeVariable)
	zero, err := consumeCommand(reserved, worker, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err = zero.Validate(); err != nil {
		t.Fatal(err)
	}
	used, released, err := zero.TerminalUsage()
	if err != nil || used != 0 || released != 100 || zero.Status != ChargeSettled || zero.CloseReason != ChargeConsume || zero.Revision != 2 {
		t.Fatalf("zero-use = %+v consumed %d released %d err %v", zero, used, released, err)
	}
	if zero.Consumed == nil || zero.Released == nil || *zero.Consumed != 0 {
		t.Fatal("zero-use normalized to a nil closure")
	}
	partial, err := consumeCommand(reserved, worker, 63, 2)
	if err != nil || partial.Status != ChargeSettled {
		t.Fatal(err)
	}
	if used, released, err = partial.TerminalUsage(); err != nil || used != 63 || released != 37 {
		t.Fatalf("variable split %d %d %v", used, released, err)
	}
	sameHeight, err := consumeCommand(reserved, worker, 0, reserved.ReservedAtHeight)
	if err != nil || sameHeight.ClosedAtHeight != reserved.ReservedAtHeight {
		t.Fatal(err)
	}
	if _, err = consumeCommand(reserved, worker, 101, 2); !errors.Is(err, ErrChargeAmount) {
		t.Fatal(err)
	}
	fixed, _, fixedWorker := reserveCharge(t, ChargeFixed)
	full, err := consumeCommand(fixed, fixedWorker, 100, 2)
	if err != nil || full.Status != ChargeSettled {
		t.Fatal(err)
	}
	if _, err = consumeCommand(fixed, fixedWorker, 0, 2); !errors.Is(err, ErrChargeAmount) {
		t.Fatalf("fixed zero-use = %v", err)
	}
	rejectCmd := ChargeCommand{Version: 1, NetworkID: reserved.Terms.NetworkID, ChargeID: reserved.Terms.ID(), RequestID: ChargeDigest("test", []byte("reject")), ExpectedRevision: 1, Action: ChargeReject, Evidence: ChargeDigest("test", []byte("why"))}
	if err = rejectCmd.Sign(worker); err != nil {
		t.Fatal(err)
	}
	rejected, err := TransitionCharge(&reserved, rejectCmd, 2)
	if err != nil || rejected.Status != ChargeReleased || rejected.CloseReason != ChargeReject {
		t.Fatal(err, rejected.Status)
	}
	if used, released, err = rejected.TerminalUsage(); err != nil || used != 0 || released != 100 {
		t.Fatal(used, released, err)
	}
	if rejected.Status == zero.Status {
		t.Fatal("zero-use collapsed into rejection")
	}
	expired, err := ExpireCharge(reserved, reserved.Terms.ExpiresAtHeight)
	if err != nil {
		t.Fatal(err)
	}
	if expired.CloseReason != ChargeExpire || expired.ClosedAtHeight != reserved.Terms.ExpiresAtHeight || expired.Status != ChargeReleased {
		t.Fatalf("exact expiry = %+v", expired)
	}
	if _, err = ExpireCharge(reserved, reserved.Terms.ExpiresAtHeight-1); !errors.Is(err, ErrNotYet) {
		t.Fatalf("early expiry = %v", err)
	}
	// Height 0 is before expiry, not a blanket positive-height rejection.
	if _, err = ExpireCharge(reserved, 0); !errors.Is(err, ErrNotYet) {
		t.Fatalf("height 0 expiry = %v", err)
	}
	if _, err = consumeCommand(reserved, worker, 63, reserved.Terms.ExpiresAtHeight); !errors.Is(err, ErrChargeExpired) {
		t.Fatalf("consume at expiry = %v", err)
	}
	raw, err := json.Marshal(zero)
	if err != nil {
		t.Fatal(err)
	}
	var round Charge
	if err = json.Unmarshal(raw, &round); err != nil || round.Validate() != nil || round.Consumed == nil || *round.Consumed != 0 {
		t.Fatalf("json closure = %+v %v", round, err)
	}

	u64 := func(v uint64) *uint64 { return &v }
	cases := map[string]struct {
		mutate func(*Charge)
		want   error
	}{
		"nil-closure":       {func(c *Charge) { c.Consumed, c.Released = nil, nil }, ErrChargeTerms},
		"consumed-only":     {func(c *Charge) { c.Released = nil }, ErrChargeTerms},
		"released-only":     {func(c *Charge) { c.Consumed = nil }, ErrChargeTerms},
		"reason-mismatch":   {func(c *Charge) { c.CloseReason = ChargeReject }, ErrBadState},
		"status-mismatch":   {func(c *Charge) { c.Status = ChargeReleased }, ErrChargeAmount},
		"revision-open":     {func(c *Charge) { c.Revision = 1 }, ErrChargeRevision},
		"revision-high":     {func(c *Charge) { c.Revision = 3 }, ErrChargeRevision},
		"wrapped-sum":       {func(c *Charge) { c.Consumed, c.Released = u64(c.Terms.MaxAmount+10), u64(^uint64(0)-9) }, ErrChargeAmount},
		"carry":             {func(c *Charge) { c.Consumed, c.Released = u64(uint64(1)<<63), u64(uint64(1)<<63) }, ErrChargeAmount},
		"close-before-open": {func(c *Charge) { c.ClosedAtHeight = 0 }, ErrChargeTerms},
		"reserved-closure": {func(c *Charge) {
			*c = reserved
			c.Consumed = u64(0)
		}, ErrChargeTerms},
		"reserved-revision": {func(c *Charge) { *c = reserved; c.Revision = 2 }, ErrChargeRevision},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := partial
			tc.mutate(&c)
			err := c.Validate()
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if _, _, err = c.TerminalUsage(); err == nil {
				t.Fatal("terminal usage normalized malformed closure")
			}
			sum := uint64(0)
			if c.Consumed != nil && c.Released != nil {
				sum = *c.Consumed + *c.Released
			}
			if name == "wrapped-sum" && sum != c.Terms.MaxAmount {
				t.Fatalf("fixture did not wrap to maximum: %d", sum)
			}
		})
	}
}

func FuzzChargeCodec(f *testing.F) {
	c := codecFixture()
	raw, _ := c.MarshalBinary()
	f.Add(raw)
	f.Add([]byte{})
	f.Add([]byte{255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := DecodeChargeCommand(b)
		if err != nil {
			return
		}
		round, err := c.MarshalBinary()
		if err != nil || !bytes.Equal(round, b) {
			t.Fatal("accepted noncanonical encoding")
		}
	})
}
