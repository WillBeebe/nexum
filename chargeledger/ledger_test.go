package chargeledger

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v2/internal/l2"
	"github.com/WillBeebe/nexum/v2/internal/nexum"
)

var testContext = context.Background()

func digest(s string) Hash { return nexum.ChargeDigest("test", []byte(s)) }

// persistedFilePayload is the atomic JSON representation used by the zero-dep
// stdlib test SQL harness to exercise durable file persistence and reopen.
type persistedFilePayload struct {
	MetaPresent bool              `json:"meta_present"`
	Genesis     []byte            `json:"genesis,omitempty"`
	State       []byte            `json:"state,omitempty"`
	Batches     map[uint64][]byte `json:"batches,omitempty"`
}

func openTestHost(path string, g Genesis) (*Host, error) {
	if path == "" {
		return OpenMemoryHost(g)
	}
	clean := filepath.Clean(path)
	dsn := "file:" + clean

	f, err := os.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		f.Close()
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("charge: database must be a regular file")
	}

	memDriverMu.Lock()
	backing, exists := memDriverRegistry[dsn]
	if !exists {
		backing = &memLedgerDB{batches: map[uint64][]byte{}}
		raw, rerr := os.ReadFile(clean)
		if rerr != nil {
			memDriverMu.Unlock()
			return nil, rerr
		}
		if len(raw) > 0 {
			var p persistedFilePayload
			if err := json.Unmarshal(raw, &p); err != nil {
				memDriverMu.Unlock()
				return nil, err
			}
			backing.metaPresent = p.MetaPresent
			backing.genesis = p.Genesis
			backing.state = p.State
			if p.Batches != nil {
				backing.batches = p.Batches
			}
		}
		backing.onCommit = func(snap memLedgerSnapshot) error {
			p := persistedFilePayload{
				MetaPresent: snap.metaPresent,
				Genesis:     snap.genesis,
				State:       snap.state,
				Batches:     snap.batches,
			}
			b, err := json.Marshal(p)
			if err != nil {
				return err
			}
			tmp := clean + ".tmp"
			if err := os.WriteFile(tmp, b, 0600); err != nil {
				return err
			}
			return os.Rename(tmp, clean)
		}
		memDriverRegistry[dsn] = backing
	}
	memDriverMu.Unlock()

	db, err := sql.Open(memDriverName, dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	h, err := OpenSQLHost(db, g, WithDialect(DialectSQLite), WithCloseDB(true))
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return h, nil
}

func evictTestFileCache(path string) {
	unregisterMemDB("file:" + filepath.Clean(path))
}

type fixture struct {
	g                 Genesis
	requester, worker ed25519.PrivateKey
	terms             nexum.ChargeTerms
}

func setup() fixture {
	requester := ed25519.NewKeyFromSeed(make([]byte, 32))
	seed := make([]byte, 32)
	seed[0] = 1
	worker := ed25519.NewKeyFromSeed(seed)
	p := nexum.ChargeParty(requester.Public().(ed25519.PublicKey))
	q := nexum.ChargeParty(worker.Public().(ed25519.PublicKey))
	network, unit := digest("network"), digest("unit")
	g := Genesis{Version: 1, NetworkID: network, Resources: []Resource{{unit, "test units; not redeemable"}}, Grants: []BudgetGrant{{unit, p, 1000}}, MaxLive: 8, MaxCommands: 16, Difficulty: 0}
	terms := nexum.ChargeTerms{Version: 1, NetworkID: network, Requester: p, Worker: q, RequesterNonce: digest("nonce"), ResourceID: unit, Mode: nexum.ChargeVariable, Policy: nexum.WorkerMetered, MaxAmount: 100, ExpiresAtHeight: 10, WorkTermsHash: digest("work")}
	return fixture{g, requester, worker, terms}
}
func (f fixture) auth(request string) nexum.ChargeCommand {
	t := f.terms
	c := nexum.ChargeCommand{Version: 1, NetworkID: t.NetworkID, ChargeID: t.ID(), RequestID: digest(request), Action: nexum.ChargeAuthorize, Terms: &t}
	if err := c.Sign(f.requester); err != nil {
		panic(err)
	}
	return c
}
func (f fixture) capture(amount uint64, request string) nexum.ChargeCommand {
	c := nexum.ChargeCommand{Version: 1, NetworkID: f.terms.NetworkID, ChargeID: f.terms.ID(), RequestID: digest(request), ExpectedRevision: 1, Action: nexum.ChargeConsume, Amount: amount, Evidence: digest("receipt")}
	if err := c.Sign(f.worker); err != nil {
		panic(err)
	}
	if f.terms.Policy == nexum.RequesterApproved {
		if err := c.Approve(f.requester); err != nil {
			panic(err)
		}
	}
	return c
}
func (f fixture) reject(request string) nexum.ChargeCommand {
	c := f.capture(0, request)
	c.Action = nexum.ChargeReject
	c.Approval = nil
	c.Sign(f.worker)
	return c
}
func openFixture(t *testing.T, f fixture) *Host {
	t.Helper()
	h, err := openTestHost("", f.g)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}
func submit(t *testing.T, h *Host, c nexum.ChargeCommand) Result {
	t.Helper()
	r, err := h.Submit(testContext, c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func snapshot(t *testing.T, h *Host) *State {
	t.Helper()
	s, err := h.Snapshot(testContext)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func mustRoot(t *testing.T, s *State) Hash {
	t.Helper()
	root, err := s.Root()
	if err != nil {
		t.Fatalf("Root() unexpected error: %v", err)
	}
	comm, err := s.Commitment()
	if err != nil || comm != root {
		t.Fatalf("Commitment() = (%x, %v), want (%x, nil)", comm, err, root)
	}
	return root
}
func mustWorkerUsage(t *testing.T, s *State, resource Hash, worker nexum.Party) uint64 {
	t.Helper()
	used, err := s.WorkerUsage(resource, worker)
	if err != nil {
		t.Fatalf("WorkerUsage() unexpected error: %v", err)
	}
	validated, err := s.ValidatedWorkerUsage(resource, worker)
	if err != nil || validated != used {
		t.Fatalf("ValidatedWorkerUsage() = (%d, %v), want (%d, nil)", validated, err, used)
	}
	return used
}
func assertBudget(t *testing.T, h *Host, f fixture, requester, worker uint64) {
	t.Helper()
	s := snapshot(t, h)
	reqAvail, err := s.ValidatedAvailableBudget(f.terms.ResourceID, f.terms.Requester)
	if err != nil {
		t.Fatalf("ValidatedAvailableBudget(requester): %v", err)
	}
	workAvail, err := s.ValidatedAvailableBudget(f.terms.ResourceID, f.terms.Worker)
	if err != nil {
		t.Fatalf("ValidatedAvailableBudget(worker): %v", err)
	}
	if s.AvailableBudget(f.terms.ResourceID, f.terms.Requester) != requester || reqAvail != requester || mustWorkerUsage(t, s, f.terms.ResourceID, f.terms.Worker) != worker || s.AvailableBudget(f.terms.ResourceID, f.terms.Worker) != 0 || workAvail != 0 {
		t.Fatalf("balances: %+v", s.Budgets)
	}
	if err := s.conservation(f.g); err != nil {
		t.Fatal(err)
	}
}
func rejectedUnchanged(t *testing.T, h *Host, c nexum.ChargeCommand, want error) {
	t.Helper()
	before := snapshot(t, h)
	_, err := h.Submit(testContext, c)
	if err == nil || (want != nil && !errors.Is(err, want)) {
		t.Fatalf("got %v want %v", err, want)
	}
	if after := snapshot(t, h); !reflect.DeepEqual(before, after) {
		t.Fatal("failed command changed durable state")
	}
}

func TestSettlementPoliciesAndModes(t *testing.T) {
	for _, policy := range []nexum.UsagePolicy{nexum.WorkerMetered, nexum.RequesterApproved} {
		for _, tc := range []struct {
			name   string
			mode   nexum.ChargeMode
			amount uint64
		}{{"fixed", nexum.ChargeFixed, 100}, {"variable", nexum.ChargeVariable, 63}, {"zero", nexum.ChargeVariable, 0}} {
			t.Run(fmt.Sprintf("%d/%s", policy, tc.name), func(t *testing.T) {
				f := setup()
				f.terms.Mode = tc.mode
				f.terms.Policy = policy
				h := openFixture(t, f)
				submit(t, h, f.auth("auth"))
				assertBudget(t, h, f, 900, 0)
				c := f.capture(tc.amount, "capture")
				r := submit(t, h, c)
				assertBudget(t, h, f, 1000-tc.amount, tc.amount)
				if r.Receipt.Consumed != tc.amount || r.Receipt.Released != 100-tc.amount || r.Receipt.Status != nexum.ChargeSettled {
					t.Fatal(r)
				}
				again := submit(t, h, c)
				if !reflect.DeepEqual(r, again) || snapshot(t, h).Height != 2 {
					t.Fatal("retry not stable")
				}
				rejectedUnchanged(t, h, f.capture(tc.amount, "fresh"), nexum.ErrChargeClosed)
				rejectedUnchanged(t, h, f.reject("reject"), nexum.ErrChargeClosed)
			})
		}
	}
}
func TestBoundsAuthorityAndNoTakeback(t *testing.T) {
	f := setup()
	f.terms.Policy = nexum.RequesterApproved
	h := openFixture(t, f)
	submit(t, h, f.auth("auth"))
	c := f.capture(101, "over")
	rejectedUnchanged(t, h, c, nexum.ErrChargeAmount)
	c = f.capture(63, "missing")
	c.Approval = nil
	rejectedUnchanged(t, h, c, nexum.ErrChargeSignature)
	c = f.capture(63, "wrong")
	c.Sign(f.requester)
	rejectedUnchanged(t, h, c, nexum.ErrChargeSignature)
	c = f.capture(63, "alter")
	c.Amount = 64
	c.Sign(f.worker)
	rejectedUnchanged(t, h, c, nexum.ErrChargeSignature)
	c = f.reject("takeback")
	c.Sign(f.requester)
	rejectedUnchanged(t, h, c, nexum.ErrChargeSignature)
	submit(t, h, f.reject("reject"))
	assertBudget(t, h, f, 1000, 0)
	fixed := setup()
	fixed.terms.Mode = nexum.ChargeFixed
	h2 := openFixture(t, fixed)
	submit(t, h2, fixed.auth("auth"))
	rejectedUnchanged(t, h2, fixed.capture(0, "zero"), nexum.ErrChargeAmount)
}
func TestDeadlineAndIdleProgress(t *testing.T) {
	for _, expiry := range []uint64{2, 3} {
		t.Run(fmt.Sprint(expiry), func(t *testing.T) {
			f := setup()
			f.terms.ExpiresAtHeight = expiry
			h := openFixture(t, f)
			submit(t, h, f.auth("auth"))
			if expiry == 3 {
				submit(t, h, f.capture(63, "capture"))
				assertBudget(t, h, f, 937, 63)
				return
			}
			rejectedUnchanged(t, h, f.capture(63, "late"), nexum.ErrChargeClosed)
			if err := h.Advance(testContext); err != nil {
				t.Fatal(err)
			}
			assertBudget(t, h, f, 1000, 0)
			c, _ := snapshot(t, h).Charge(f.terms.ID())
			if c.CloseReason != nexum.ChargeExpire || c.ClosedAtHeight != 2 || *c.Released != 100 {
				t.Fatal(c)
			}
			hist, err := h.Export(testContext)
			if err != nil {
				t.Fatal(err)
			}
			r := hist.Batches[1].Receipts
			if len(r) != 1 || r[0].Actor != "" || r[0].Action != nexum.ChargeExpire {
				t.Fatal(r)
			}
		})
	}
}
func TestExpiryCapacityAndOrder(t *testing.T) {
	f := setup()
	f.g.MaxLive = 2
	f.terms.ExpiresAtHeight = 3
	h := openFixture(t, f)
	a := f
	b := f
	b.terms.RequesterNonce = digest("second")
	if _, err := h.Commit(testContext, []nexum.ChargeCommand{b.auth("b"), a.auth("a")}); err != nil {
		t.Fatal(err)
	}
	c := f
	c.terms.RequesterNonce = digest("third")
	rejectedUnchanged(t, h, c.auth("c"), ErrCapacity)
	if err := h.Advance(testContext); err != nil {
		t.Fatal(err)
	}
	c.terms.ExpiresAtHeight = 10
	submit(t, h, c.auth("c")) // expiry frees capacity first
	hist, _ := h.Export(testContext)
	rs := hist.Batches[2].Receipts
	if len(rs) != 3 || id(rs[0].ChargeID) > id(rs[1].ChargeID) || rs[0].Action != nexum.ChargeExpire || rs[1].Action != nexum.ChargeExpire || rs[2].Action != nexum.ChargeAuthorize {
		t.Fatal(rs)
	}
	assertBudget(t, h, f, 900, 0)
}
func TestIdempotencyConflictsAndAuthentication(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	a := f.auth("same")
	r := submit(t, h, a)
	changed := f
	changed.terms.RequesterNonce = digest("new")
	rejectedUnchanged(t, h, changed.auth("same"), ErrRequest)
	bad := a
	bad.Signature = append([]byte(nil), a.Signature...)
	bad.Signature[0] ^= 1
	rejectedUnchanged(t, h, bad, nexum.ErrChargeSignature)
	for i := 0; i < 10; i++ {
		if err := h.Advance(testContext); err != nil {
			t.Fatal(err)
		}
	}
	before := snapshot(t, h).Height
	if got := submit(t, h, a); !reflect.DeepEqual(got, r) {
		t.Fatal("cached response changed after expiry")
	}
	if snapshot(t, h).Height != before {
		t.Fatal("retry advanced time")
	}
}
func TestFundingAndFailedBatchAtomicity(t *testing.T) {
	f := setup()
	f.terms.MaxAmount = 1001
	h := openFixture(t, f)
	rejectedUnchanged(t, h, f.auth("poor"), ErrBudgetCapacity)
	f.terms.MaxAmount = 100
	f.terms.ResourceID = digest("unknown")
	rejectedUnchanged(t, h, f.auth("unit"), ErrResource)
	f = setup()
	a := f.auth("auth")
	bad := f.capture(101, "capture")
	before := snapshot(t, h)
	if _, err := h.Commit(testContext, []nexum.ChargeCommand{a, bad}); !errors.Is(err, nexum.ErrChargeAmount) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, snapshot(t, h)) {
		t.Fatal("partial batch committed")
	}
	if _, err := h.Commit(testContext, []nexum.ChargeCommand{a, f.capture(63, "valid")}); err != nil {
		t.Fatal(err)
	}
	assertBudget(t, h, f, 937, 63)
}
func TestConcurrentSpendAndClose(t *testing.T) {
	f := setup()
	f.terms.MaxAmount = 700
	h := openFixture(t, f)
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			x := f
			x.terms.RequesterNonce = digest(fmt.Sprint(i))
			_, err := h.Submit(testContext, x.auth(fmt.Sprint(i)))
			if err == nil {
				mu.Lock()
				success++
				mu.Unlock()
			} else if !errors.Is(err, ErrBudgetCapacity) {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if success != 1 {
		t.Fatal(success)
	}
	if err := snapshot(t, h).conservation(f.g); err != nil {
		t.Fatal(err)
	}
	f = setup()
	h2 := openFixture(t, f)
	submit(t, h2, f.auth("auth"))
	success = 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := f.capture(63, "capture")
			if i == 1 {
				c = f.reject("reject")
			}
			_, err := h2.Submit(testContext, c)
			if err == nil {
				mu.Lock()
				success++
				mu.Unlock()
			} else if !errors.Is(err, nexum.ErrChargeClosed) {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if success != 1 {
		t.Fatal(success)
	}
}
func TestDurableFaultRecovery(t *testing.T) {
	for _, point := range []string{"before-write", "after-batch-write", "before-commit", "after-commit"} {
		t.Run(point, func(t *testing.T) {
			f := setup()
			path := filepath.Join(t.TempDir(), "charges.db")
			t.Cleanup(func() { evictTestFileCache(path) })
			h, err := openTestHost(path, f.g)
			if err != nil {
				t.Fatal(err)
			}
			submit(t, h, f.auth("auth"))
			injected := errors.New("lost process/response")
			h.fail = func(p string) error {
				if p == point {
					return injected
				}
				return nil
			}
			command := f.capture(63, "capture")
			if _, err = h.Submit(testContext, command); !errors.Is(err, injected) {
				t.Fatal(err)
			}
			h.Close()
			evictTestFileCache(path)
			h, err = openTestHost(path, f.g)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			if point == "after-commit" {
				assertBudget(t, h, f, 937, 63)
			} else {
				assertBudget(t, h, f, 900, 0)
			}
			submit(t, h, command)
			assertBudget(t, h, f, 937, 63)
			if snapshot(t, h).Height != 2 {
				t.Fatal("duplicate commit")
			}
		})
	}
}
func TestHistoryTampering(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	submit(t, h, f.auth("auth"))
	submit(t, h, f.capture(63, "capture"))
	history, _ := h.Export(testContext)
	if _, err := VerifyHistory(history, f.g.Hash()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*History){
		"genesis": func(h *History) { h.Genesis.Grants[0].Amount++ },
		"height":  func(h *History) { h.Batches[1].Header.Height++ },
		"recipient": func(h *History) {
			c, _ := nexum.DecodeChargeCommand(h.Batches[0].Commands[0])
			c.Terms.Worker = c.Terms.Requester
			raw, _ := json.Marshal(c)
			h.Batches[0].Commands[0] = raw
		},
		"receipt": func(h *History) { h.Batches[1].Receipts[0].Consumed++ },
		"state":   func(h *History) { h.Batches[1].Header.NextState[0] ^= 1 },
		"parent":  func(h *History) { h.Batches[1].Header.Parent[0] ^= 1 },
		"signature": func(h *History) {
			c, _ := nexum.DecodeChargeCommand(h.Batches[1].Commands[0])
			c.Signature[0] ^= 1
			h.Batches[1].Commands[0], _ = c.MarshalBinary()
		},
	}
	raw, _ := json.Marshal(history)
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			var changed History
			json.Unmarshal(raw, &changed)
			mutate(&changed)
			if _, err := VerifyHistory(changed, f.g.Hash()); err == nil {
				t.Fatal("tamper accepted")
			}
		})
	}
	// Re-mining a forged next root must not bypass transition replay.
	var changed History
	json.Unmarshal(raw, &changed)
	changed.Batches[1].Header.NextState[0] ^= 1
	changed.Batches[1].Seal, _ = l2.SealCharge(changed.Batches[1].Header, 0)
	if _, err := VerifyHistory(changed, f.g.Hash()); err == nil {
		t.Fatal("forged execution accepted after reseal")
	}
}
func TestPersistedCacheTamperingAndWrongGenesis(t *testing.T) {
	f := setup()
	path := filepath.Join(t.TempDir(), "ledger.db")
	t.Cleanup(func() { evictTestFileCache(path) })
	h, err := openTestHost(path, f.g)
	if err != nil {
		t.Fatal(err)
	}
	submit(t, h, f.auth("a"))
	s := snapshot(t, h)
	for k, a := range s.Budgets {
		a.Available++
		s.Budgets[k] = a
		break
	}
	raw, _ := json.Marshal(s)
	if _, err = h.db.Exec("UPDATE charge_meta SET state=?", raw); err != nil {
		t.Fatal(err)
	}
	h.Close()
	evictTestFileCache(path)
	if reopened, err := openTestHost(path, f.g); err == nil {
		reopened.Close()
		t.Fatal("tampered cache accepted")
	}
	other := f.g
	other.NetworkID = digest("other")
	if reopened, err := openTestHost(path, other); err == nil {
		reopened.Close()
		t.Fatal("wrong genesis accepted")
	}
}
func TestGeneratedHistoriesConserveFunds(t *testing.T) {
	f := setup()
	f.g.MaxLive = 32
	h := openFixture(t, f)
	rng := rand.New(rand.NewSource(1701))
	for i := 0; i < 70; i++ {
		x := f
		x.terms.RequesterNonce = digest(fmt.Sprintf("nonce/%d", i))
		x.terms.MaxAmount = uint64(1 + rng.Intn(30))
		x.terms.ExpiresAtHeight = snapshot(t, h).Height + 3
		a := x.auth(fmt.Sprintf("auth/%d", i))
		_, err := h.Submit(testContext, a)
		if err != nil {
			if !errors.Is(err, ErrBudgetCapacity) {
				t.Fatal(err)
			}
			continue
		}
		switch rng.Intn(3) {
		case 0:
			submit(t, h, x.capture(uint64(rng.Intn(int(x.terms.MaxAmount)+1)), fmt.Sprintf("cap/%d", i)))
		case 1:
			submit(t, h, x.reject(fmt.Sprintf("reject/%d", i)))
		case 2:
			if err := h.Advance(testContext); err != nil {
				t.Fatal(err)
			}
		}
		if err := snapshot(t, h).conservation(f.g); err != nil {
			t.Fatal(err)
		}
	}
	hist, _ := h.Export(testContext)
	verified, err := VerifyHistory(hist, f.g.Hash())
	if err != nil {
		t.Fatal(err)
	}
	if mustRoot(t, verified) != mustRoot(t, snapshot(t, h)) {
		t.Fatal("replay mismatch")
	}
}

func TestIndependentHostsCannotDoubleSpendSharedDatabase(t *testing.T) {
	f := setup()
	f.terms.MaxAmount = 700
	path := filepath.Join(t.TempDir(), "shared.db")
	t.Cleanup(func() { evictTestFileCache(path) })
	first, err := openTestHost(path, f.g)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := openTestHost(path, f.g)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	hosts := []*Host{first, second}
	start := make(chan struct{})
	results := make(chan error, 2)
	for i, h := range hosts {
		go func(i int, h *Host) {
			<-start
			x := f
			x.terms.RequesterNonce = digest(fmt.Sprintf("host/%d", i))
			_, err := h.Submit(testContext, x.auth(fmt.Sprintf("request/%d", i)))
			results <- err
		}(i, h)
	}
	close(start)
	success := 0
	for range hosts {
		if err := <-results; err == nil {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("committed reservations = %d", success)
	}
	one, two := snapshot(t, first), snapshot(t, second)
	if mustRoot(t, one) != mustRoot(t, two) || one.AvailableBudget(f.terms.ResourceID, f.terms.Requester) != 300 {
		t.Fatal("shared database diverged")
	}
}
func TestSupplyAndBoundaryAmounts(t *testing.T) {
	f := setup()
	f.g.Grants[0].Amount = nexum.MaxChargeAmount
	f.terms.MaxAmount = nexum.MaxChargeAmount
	h := openFixture(t, f)
	submit(t, h, f.auth("max"))
	submit(t, h, f.capture(nexum.MaxChargeAmount, "capture"))
	assertBudget(t, h, f, 0, nexum.MaxChargeAmount)
	g := f.g
	g.Grants = append(append([]BudgetGrant(nil), g.Grants...), BudgetGrant{ResourceID: f.terms.ResourceID, Party: f.terms.Worker, Amount: 1})
	if _, err := NewState(g); !errors.Is(err, nexum.ErrChargeAmount) {
		t.Fatal("overflowing supply accepted", err)
	}
}
func TestAdmissionAndGenesisOwnership(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	original := f.g.Hash()
	f.g.Resources[0].Definition = "mutated after open"
	f.g.Grants[0].Amount = 0
	history, err := h.Export(testContext)
	if err != nil {
		t.Fatal(err)
	}
	if history.Genesis.Hash() != original {
		t.Fatal("caller mutation changed genesis")
	}
	commands := make([]nexum.ChargeCommand, 17)
	before := snapshot(t, h)
	if _, err = h.Commit(testContext, commands); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, snapshot(t, h)) {
		t.Fatal("admission mutated state")
	}
	submit(t, h, f.auth("a"))
	c := f.capture(63, "cap")
	c.NetworkID = digest("other")
	c.Sign(f.worker)
	rejectedUnchanged(t, h, c, nexum.ErrChargeTerms)
	c = f.capture(63, "revision")
	c.ExpectedRevision = 0 // invalid capture wire profile
	if err = c.Sign(f.worker); err == nil {
		t.Fatal("invalid revision signed")
	}
}

func TestRequesterNonceCannotBeReusedWithChangedTerms(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	submit(t, h, f.auth("a"))
	submit(t, h, f.reject("r"))
	changed := f
	changed.terms.MaxAmount = 50
	rejectedUnchanged(t, h, changed.auth("new-request"), ErrRequest)
	changed.terms.RequesterNonce = digest("fresh-nonce")
	submit(t, h, changed.auth("new-request"))
	assertBudget(t, h, f, 950, 0)
}

func TestCanonicalStateAndGenesisOrdering(t *testing.T) {
	f := setup()
	f.g.Resources = append(f.g.Resources, Resource{ID: digest("unit2"), Definition: "second test unit"})
	f.g.Grants = append(f.g.Grants, BudgetGrant{ResourceID: digest("unit2"), Party: f.terms.Worker, Amount: 7})
	one, err := NewState(f.g)
	if err != nil {
		t.Fatal(err)
	}
	f.g.Resources[0], f.g.Resources[1] = f.g.Resources[1], f.g.Resources[0]
	f.g.Grants[0], f.g.Grants[1] = f.g.Grants[1], f.g.Grants[0]
	two, err := NewState(f.g)
	if err != nil {
		t.Fatal(err)
	}
	if mustRoot(t, one) != mustRoot(t, two) {
		t.Fatal("input ordering changed canonical state")
	}
	emptyOps := operationsRoot(nil)
	emptyReceipts := receiptsRoot(nil)
	if emptyOps == emptyReceipts {
		t.Fatal("domain separation missing")
	}
	// Fixed profile vectors cover empty lists and genesis-bound state encoding.
	for _, vector := range []struct {
		got  Hash
		want string
	}{
		{emptyOps, "c2a13b5800a42027391f2986d528fca79c72ef501de917942220bcc7c4ddb1d5"},
		{emptyReceipts, "4f560a062f09d3367b0faa7570d2cdc84afc49a5cf2b3b89c9dde33e905ef37b"},
		{f.g.Hash(), "6bc2952c870a37f7cf04070bc6f6b2ff03afc8783e0f6eee6e08af7f08a708a4"},
		{mustRoot(t, one), "8f82be0234992752d84940841a9c97de37528f064fff860bb6f91b9b87c3f890"},
	} {
		if id(vector.got) != vector.want {
			t.Fatalf("commitment changed: %x want %s", vector.got, vector.want)
		}
	}
}
func TestSnapshotAndHistoryDoNotAliasLiveState(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	submit(t, h, f.auth("auth"))
	submit(t, h, f.capture(63, "capture"))
	before := mustRoot(t, snapshot(t, h))
	s := snapshot(t, h)
	if got, ok := s.Charge(f.terms.ID()); ok {
		*got.Consumed = 1
		*got.Released = 99
		if mustRoot(t, s) != before {
			t.Fatal("Charge() aliased internal closure pointers")
		}
	} else {
		t.Fatal("expected committed charge")
	}
	for k, c := range s.Charges {
		c.Terms.MaxAmount = 1
		s.Charges[k] = c
	}
	for k, a := range s.Budgets {
		a.Available = 0
		s.Budgets[k] = a
	}
	history, _ := h.Export(testContext)
	history.Genesis.Grants[0].Amount = 0
	history.Batches[0].Commands[0][0] ^= 1
	if mustRoot(t, snapshot(t, h)) != before {
		t.Fatal("caller mutated durable state")
	}
}
func TestUnsupportedProfileFailsBeforeMutation(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	c := f.auth("a")
	c.Version = 2
	rejectedUnchanged(t, h, c, nexum.ErrChargeVersion)
}

func TestHeightClockExpiresWithoutUserCommands(t *testing.T) {
	f := setup()
	f.terms.ExpiresAtHeight = 3
	h := openFixture(t, f)
	submit(t, h, f.auth("auth"))
	ticks := make(chan time.Time, 2)
	ticks <- time.Unix(999999, 0)
	ticks <- time.Unix(1, 0)
	close(ticks)
	if err := h.RunHeightClock(testContext, ticks); err != nil {
		t.Fatal(err)
	}
	assertBudget(t, h, f, 1000, 0)
	if snapshot(t, h).Height != 3 {
		t.Fatal("clock not advanced")
	}
	ctx, cancel := context.WithCancel(testContext)
	cancel()
	if err := h.RunHeightClock(ctx, make(chan time.Time)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestChargeClosureBoundaries(t *testing.T) {
	cases := []struct {
		name       string
		mode       nexum.ChargeMode
		amount     uint64
		reject     bool
		expire     bool
		wantUsed   uint64
		wantStatus nexum.ChargeStatus
		wantReason nexum.ChargeAction
	}{
		{"zero", nexum.ChargeVariable, 0, false, false, 0, nexum.ChargeSettled, nexum.ChargeConsume},
		{"variable", nexum.ChargeVariable, 63, false, false, 63, nexum.ChargeSettled, nexum.ChargeConsume},
		{"fixed", nexum.ChargeFixed, 100, false, false, 100, nexum.ChargeSettled, nexum.ChargeConsume},
		{"reject", nexum.ChargeVariable, 0, true, false, 0, nexum.ChargeReleased, nexum.ChargeReject},
		{"expire", nexum.ChargeVariable, 0, false, true, 0, nexum.ChargeReleased, nexum.ChargeExpire},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setup()
			f.terms.Mode = tc.mode
			if tc.expire {
				f.terms.ExpiresAtHeight = 2
			}
			path := filepath.Join(t.TempDir(), "closure.db")
			t.Cleanup(func() { evictTestFileCache(path) })
			h, err := openTestHost(path, f.g)
			if err != nil {
				t.Fatal(err)
			}
			auth := f.auth("auth")
			submit(t, h, auth)
			var closing nexum.ChargeCommand
			if tc.expire {
				rejectedUnchanged(t, h, f.capture(63, "at-expiry"), nexum.ErrChargeClosed)
				if err = h.Advance(testContext); err != nil {
					t.Fatal(err)
				}
			} else if tc.reject {
				closing = f.reject("reject")
				submit(t, h, closing)
			} else {
				closing = f.capture(tc.amount, "capture")
				submit(t, h, closing)
			}
			available := uint64(1000 - tc.wantUsed)
			assertBudget(t, h, f, available, tc.wantUsed)
			charge, ok := snapshot(t, h).Charge(f.terms.ID())
			if !ok || charge.Validate() != nil || charge.Status != tc.wantStatus || charge.CloseReason != tc.wantReason || charge.Revision != 2 {
				t.Fatalf("charge %+v err %v", charge, charge.Validate())
			}
			used, released, err := charge.TerminalUsage()
			if err != nil || used != tc.wantUsed || released != f.terms.MaxAmount-tc.wantUsed {
				t.Fatalf("usage %d %d %v", used, released, err)
			}
			if tc.expire && charge.ClosedAtHeight != f.terms.ExpiresAtHeight {
				t.Fatalf("close height %d", charge.ClosedAtHeight)
			}
			if !tc.expire && !tc.reject && charge.ReservedAtHeight == charge.ClosedAtHeight && tc.name != "same-batch" {
				// Separate batches close strictly after reservation.
				if charge.ClosedAtHeight <= charge.ReservedAtHeight {
					t.Fatal(charge.ReservedAtHeight, charge.ClosedAtHeight)
				}
			}
			h.Close()
			evictTestFileCache(path)
			h, err = openTestHost(path, f.g)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			assertBudget(t, h, f, available, tc.wantUsed)
			if err = snapshot(t, h).conservation(f.g); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, h).Height
			if tc.expire {
				if got := submit(t, h, auth); got.Receipt.Action != nexum.ChargeAuthorize || snapshot(t, h).Height != before {
					t.Fatal("expiry retry changed history")
				}
			} else if again := submit(t, h, closing); again.Receipt.Consumed != tc.wantUsed || snapshot(t, h).Height != before {
				t.Fatal("retry changed history")
			}
			worker := f
			worker.requester, worker.worker = f.worker, f.requester
			worker.terms.Requester, worker.terms.Worker = f.terms.Worker, f.terms.Requester
			worker.terms.RequesterNonce = digest("spend-" + tc.name)
			worker.terms.MaxAmount = 1
			worker.terms.ExpiresAtHeight = snapshot(t, h).Height + 5
			rejectedUnchanged(t, h, worker.auth("spend"), ErrBudgetCapacity)
			if snapshot(t, h).AvailableBudget(f.terms.ResourceID, f.terms.Worker) != 0 {
				t.Fatal("worker gained an allowance")
			}
		})
	}

	t.Run("same-batch-zero", func(t *testing.T) {
		f := setup()
		h := openFixture(t, f)
		if _, err := h.Commit(testContext, []nexum.ChargeCommand{f.auth("a"), f.capture(0, "z")}); err != nil {
			t.Fatal(err)
		}
		charge, _ := snapshot(t, h).Charge(f.terms.ID())
		if err := charge.Validate(); err != nil || charge.Status != nexum.ChargeSettled || charge.ReservedAtHeight != charge.ClosedAtHeight || charge.Consumed == nil || *charge.Consumed != 0 {
			t.Fatalf("same-height zero-use %+v %v", charge, err)
		}
		assertBudget(t, h, f, 1000, 0)
	})

	if err := expiryFirst([]Receipt{{Action: nexum.ChargeExpire, Height: 2}, {Action: nexum.ChargeAuthorize, Height: 2}}); err != nil {
		t.Fatal(err)
	}
	if err := expiryFirst([]Receipt{{Action: nexum.ChargeAuthorize, Height: 2}, {Action: nexum.ChargeExpire, Height: 2}}); err == nil {
		t.Fatal("command before expiry accepted")
	}
}

func TestMalformedClosureIsNotUsage(t *testing.T) {
	f := setup()
	path := filepath.Join(t.TempDir(), "malformed.db")
	t.Cleanup(func() { evictTestFileCache(path) })
	h, err := openTestHost(path, f.g)
	if err != nil {
		t.Fatal(err)
	}
	submit(t, h, f.auth("auth"))
	submit(t, h, f.capture(63, "capture"))
	base := snapshot(t, h)
	corrupt := base.clone()
	for k, c := range corrupt.Charges {
		c.Released = nil
		corrupt.Charges[k] = c
	}
	if err = corrupt.conservation(f.g); !errors.Is(err, nexum.ErrChargeTerms) {
		t.Fatalf("one-sided closure = %v", err)
	}
	if root, err := corrupt.Root(); !errors.Is(err, nexum.ErrChargeTerms) || root != (Hash{}) {
		t.Fatalf("corrupt.Root() = (%x, %v), want (zero, ErrChargeTerms)", root, err)
	}
	if comm, err := corrupt.Commitment(); !errors.Is(err, nexum.ErrChargeTerms) || comm != (Hash{}) {
		t.Fatalf("corrupt.Commitment() = (%x, %v), want (zero, ErrChargeTerms)", comm, err)
	}
	if used, err := corrupt.WorkerUsage(f.terms.ResourceID, f.terms.Worker); !errors.Is(err, nexum.ErrChargeTerms) || used != 0 {
		t.Fatalf("corrupt.WorkerUsage() = (%d, %v), want (0, ErrChargeTerms)", used, err)
	}
	if used, err := corrupt.ValidatedWorkerUsage(f.terms.ResourceID, f.terms.Worker); !errors.Is(err, nexum.ErrChargeTerms) || used != 0 {
		t.Fatalf("corrupt.ValidatedWorkerUsage() = (%d, %v), want (0, ErrChargeTerms)", used, err)
	}
	if avail, err := corrupt.ValidatedAvailableBudget(f.terms.ResourceID, f.terms.Requester); !errors.Is(err, nexum.ErrChargeTerms) || avail != 0 {
		t.Fatalf("corrupt.ValidatedAvailableBudget() = (%d, %v), want (0, ErrChargeTerms)", avail, err)
	}
	if _, _, err = transition(f.g, corrupt, nil); err == nil {
		t.Fatal("corrupt prior entered a batch")
	}

	var nilState *State
	if nilState.clone() != nil {
		t.Fatal("nilState.clone() returned non-nil")
	}
	if got, ok := nilState.Charge(f.terms.ID()); ok || got != (nexum.Charge{}) {
		t.Fatalf("nilState.Charge() = (%+v, %v)", got, ok)
	}
	if got := nilState.AvailableBudget(f.terms.ResourceID, f.terms.Requester); got != 0 {
		t.Fatalf("nilState.AvailableBudget() = %d", got)
	}
	if err := nilState.ValidateCharges(); !errors.Is(err, ErrHistory) {
		t.Fatalf("nilState.ValidateCharges() = %v", err)
	}
	if root, err := nilState.Root(); !errors.Is(err, ErrHistory) || root != (Hash{}) {
		t.Fatalf("nilState.Root() = (%x, %v)", root, err)
	}
	if comm, err := nilState.Commitment(); !errors.Is(err, ErrHistory) || comm != (Hash{}) {
		t.Fatalf("nilState.Commitment() = (%x, %v)", comm, err)
	}
	if used, err := nilState.WorkerUsage(f.terms.ResourceID, f.terms.Worker); !errors.Is(err, ErrHistory) || used != 0 {
		t.Fatalf("nilState.WorkerUsage() = (%d, %v)", used, err)
	}
	if used, err := nilState.ValidatedWorkerUsage(f.terms.ResourceID, f.terms.Worker); !errors.Is(err, ErrHistory) || used != 0 {
		t.Fatalf("nilState.ValidatedWorkerUsage() = (%d, %v)", used, err)
	}
	if avail, err := nilState.ValidatedAvailableBudget(f.terms.ResourceID, f.terms.Requester); !errors.Is(err, ErrHistory) || avail != 0 {
		t.Fatalf("nilState.ValidatedAvailableBudget() = (%d, %v)", avail, err)
	}

	normalized := base.clone()
	for k, c := range normalized.Charges {
		c.Consumed, c.Released = nil, nil
		normalized.Charges[k] = c
	}
	for k, a := range normalized.Budgets {
		a.Available = 1000
		normalized.Budgets[k] = a
	}
	if err = normalized.conservation(f.g); err == nil {
		t.Fatal("missing closure counted as zero consumption")
	}

	wrap := base.clone()
	over, rest := f.terms.MaxAmount+10, ^uint64(0)-9
	for k, c := range wrap.Charges {
		c.Consumed, c.Released = &over, &rest
		wrap.Charges[k] = c
	}
	if err = wrap.conservation(f.g); !errors.Is(err, nexum.ErrChargeAmount) {
		t.Fatalf("wrapped quantities = %v", err)
	}

	credited := base.clone()
	requesterKey := accountKey(f.terms.ResourceID, f.terms.Requester)
	account := credited.Budgets[requesterKey]
	account.Available -= 63
	credited.Budgets[requesterKey] = account
	workerKey := accountKey(f.terms.ResourceID, f.terms.Worker)
	credited.Budgets[workerKey] = BudgetAccount{ResourceID: f.terms.ResourceID, Party: f.terms.Worker, Available: 63}
	if used, err := credited.ValidatedWorkerUsage(f.terms.ResourceID, f.terms.Worker); err != nil || used != 63 {
		t.Fatalf("attribution %d %v", used, err)
	}
	if err = credited.conservation(f.g); err == nil {
		t.Fatal("worker allowance accepted")
	}

	raw, err := json.Marshal(corrupt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.db.Exec("UPDATE charge_meta SET state=?", raw); err != nil {
		t.Fatal(err)
	}
	h.Close()
	evictTestFileCache(path)
	if reopened, err := openTestHost(path, f.g); err == nil {
		reopened.Close()
		t.Fatal("corrupted persisted history accepted")
	}
}

func TestResourceConsumptionCannotBecomeWorkerBudget(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	submit(t, h, f.auth("request"))
	submit(t, h, f.capture(63, "usage"))
	s := snapshot(t, h)
	if mustWorkerUsage(t, s, f.terms.ResourceID, f.terms.Worker) != 63 || s.AvailableBudget(f.terms.ResourceID, f.terms.Worker) != 0 {
		t.Fatal("usage created transferable budget")
	}
	// Performing work does not authorize the worker to schedule its own work.
	x := f
	x.requester, x.worker = f.worker, f.requester
	x.terms.Requester, x.terms.Worker = f.terms.Worker, f.terms.Requester
	x.terms.RequesterNonce = digest("worker-attempt")
	x.terms.MaxAmount = 1
	rejectedUnchanged(t, h, x.auth("respend-usage"), ErrBudgetCapacity)
}

func assertStateAccessorsConsistent(t testing.TB, s *State, g Genesis, unit Hash, requester, worker nexum.Party, chargeID Hash) {
	t.Helper()
	validErr := s.ValidateCharges()
	root, rootErr := s.Root()
	comm, commErr := s.Commitment()
	if root != comm || (rootErr == nil) != (commErr == nil) {
		t.Fatalf("Root() = (%x, %v) != Commitment() = (%x, %v)", root, rootErr, comm, commErr)
	}
	used, usedErr := s.WorkerUsage(unit, worker)
	valUsed, valUsedErr := s.ValidatedWorkerUsage(unit, worker)
	if used != valUsed || (usedErr == nil) != (valUsedErr == nil) {
		t.Fatalf("WorkerUsage() = (%d, %v) != ValidatedWorkerUsage() = (%d, %v)", used, usedErr, valUsed, valUsedErr)
	}
	rawAvail := s.AvailableBudget(unit, requester)
	valAvail, valAvailErr := s.ValidatedAvailableBudget(unit, requester)
	_ = s.AvailableBudget(unit, worker)
	_, _ = s.ValidatedAvailableBudget(unit, worker)
	if validErr != nil {
		if rootErr == nil || root != (Hash{}) {
			t.Fatalf("invalid state (%v) produced Root %x", validErr, root)
		}
		if usedErr == nil || used != 0 {
			t.Fatalf("invalid state (%v) produced WorkerUsage %d", validErr, used)
		}
		if valAvailErr == nil || valAvail != 0 {
			t.Fatalf("invalid state (%v) produced ValidatedAvailableBudget %d", validErr, valAvail)
		}
	} else {
		if rootErr != nil {
			t.Fatalf("valid state failed Root(): %v", rootErr)
		}
		if valAvailErr != nil || valAvail != rawAvail {
			t.Fatalf("valid state ValidatedAvailableBudget() = (%d, %v), want (%d, nil)", valAvail, valAvailErr, rawAvail)
		}
	}
	if got, ok := s.Charge(chargeID); ok {
		if got.Consumed != nil {
			orig := *got.Consumed
			*got.Consumed = orig ^ 0xff
			again, _ := s.Charge(chargeID)
			if again.Consumed == nil || *again.Consumed != orig {
				t.Fatal("Charge() leaked mutable Consumed pointer")
			}
		}
		if got.Released != nil {
			orig := *got.Released
			*got.Released = orig ^ 0xff
			again, _ := s.Charge(chargeID)
			if again.Released == nil || *again.Released != orig {
				t.Fatal("Charge() leaked mutable Released pointer")
			}
		}
	}
	_ = s.clone()
	_ = s.conservation(g)
}

func TestStateMethodsNeverPanicOnMalformedStructs(t *testing.T) {
	f := setup()
	h := openFixture(t, f)
	submit(t, h, f.auth("auth"))
	reservedSnap := snapshot(t, h)
	submit(t, h, f.capture(63, "capture"))
	settledSnap := snapshot(t, h)
	chargeKey := id(f.terms.ID())
	budgetKey := accountKey(f.terms.ResourceID, f.terms.Requester)

	u64p := func(v uint64) *uint64 { return &v }

	badCases := []struct {
		name  string
		build func() *State
	}{
		{"nil-state", func() *State { return nil }},
		{"nil-maps-with-bad-charge-key", func() *State {
			return &State{Charges: map[string]nexum.Charge{"bad": {}}}
		}},
		{"settled-nil-released", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.Released = nil
			s.Charges[chargeKey] = c
			return s
		}},
		{"settled-nil-consumed", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.Consumed = nil
			s.Charges[chargeKey] = c
			return s
		}},
		{"settled-both-nil", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.Consumed, c.Released = nil, nil
			s.Charges[chargeKey] = c
			return s
		}},
		{"reserved-with-consumed", func() *State {
			s := reservedSnap.clone()
			c := s.Charges[chargeKey]
			c.Consumed = u64p(10)
			s.Charges[chargeKey] = c
			return s
		}},
		{"reserved-with-both-pointers", func() *State {
			s := reservedSnap.clone()
			c := s.Charges[chargeKey]
			c.Consumed, c.Released = u64p(10), u64p(90)
			s.Charges[chargeKey] = c
			return s
		}},
		{"reserved-due-unexpired", func() *State {
			s := reservedSnap.clone()
			s.Height = f.terms.ExpiresAtHeight
			return s
		}},
		{"reserved-height-above-state", func() *State {
			s := reservedSnap.clone()
			s.Height = 0
			return s
		}},
		{"closed-height-above-state", func() *State {
			s := settledSnap.clone()
			s.Height = 1
			return s
		}},
		{"closed-before-reserved", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.ReservedAtHeight = 2
			c.ClosedAtHeight = 1
			s.Charges[chargeKey] = c
			return s
		}},
		{"mismatched-revision-settled", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.Revision = 1
			s.Charges[chargeKey] = c
			return s
		}},
		{"mismatched-revision-reserved", func() *State {
			s := reservedSnap.clone()
			c := s.Charges[chargeKey]
			c.Revision = 2
			s.Charges[chargeKey] = c
			return s
		}},
		{"unknown-status", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.Status = 255
			s.Charges[chargeKey] = c
			return s
		}},
		{"mismatched-close-reason", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.CloseReason = nexum.ChargeReject
			s.Charges[chargeKey] = c
			return s
		}},
		{"overflow-closure-sum", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			c.Consumed = u64p(^uint64(0))
			c.Released = u64p(101)
			s.Charges[chargeKey] = c
			return s
		}},
		{"wrong-charge-map-key", func() *State {
			s := settledSnap.clone()
			c := s.Charges[chargeKey]
			delete(s.Charges, chargeKey)
			s.Charges["wrong-key"] = c
			return s
		}},
		{"duplicate-charge-under-extra-key", func() *State {
			s := settledSnap.clone()
			s.Charges["extra-key"] = s.Charges[chargeKey]
			return s
		}},
		{"wrong-budget-map-key", func() *State {
			s := settledSnap.clone()
			b := s.Budgets[budgetKey]
			delete(s.Budgets, budgetKey)
			s.Budgets["wrong-budget-key"] = b
			return s
		}},
		{"overflow-budget-available", func() *State {
			s := settledSnap.clone()
			b := s.Budgets[budgetKey]
			b.Available = nexum.MaxChargeAmount + 1
			s.Budgets[budgetKey] = b
			return s
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.build()
			assertStateAccessorsConsistent(t, s, f.g, f.terms.ResourceID, f.terms.Requester, f.terms.Worker, f.terms.ID())
			if err := s.ValidateCharges(); err == nil {
				t.Fatalf("expected ValidateCharges error for %s", tc.name)
			}
			if _, err := s.Root(); err == nil {
				t.Fatalf("expected Root error for %s", tc.name)
			}
			if _, err := s.WorkerUsage(f.terms.ResourceID, f.terms.Worker); err == nil {
				t.Fatalf("expected WorkerUsage error for %s", tc.name)
			}
			if _, err := s.ValidatedAvailableBudget(f.terms.ResourceID, f.terms.Requester); err == nil {
				t.Fatalf("expected ValidatedAvailableBudget error for %s", tc.name)
			}
		})
	}

	t.Run("worker-usage-sum-overflow", func(t *testing.T) {
		s := &State{
			Height:      2,
			GenesisHash: f.g.Hash(),
			Budgets:     map[string]BudgetAccount{},
			Charges:     map[string]nexum.Charge{},
			Requests:    map[string]Request{},
		}
		t1 := f.terms
		t1.MaxAmount = nexum.MaxChargeAmount
		t1.RequesterNonce = digest("overflow-1")
		c1 := nexum.Charge{
			Terms:            t1,
			Status:           nexum.ChargeSettled,
			Revision:         2,
			ReservedAtHeight: 1,
			ClosedAtHeight:   2,
			Consumed:         u64p(nexum.MaxChargeAmount),
			Released:         u64p(0),
			CloseReason:      nexum.ChargeConsume,
		}
		t2 := f.terms
		t2.MaxAmount = 1
		t2.RequesterNonce = digest("overflow-2")
		c2 := nexum.Charge{
			Terms:            t2,
			Status:           nexum.ChargeSettled,
			Revision:         2,
			ReservedAtHeight: 1,
			ClosedAtHeight:   2,
			Consumed:         u64p(1),
			Released:         u64p(0),
			CloseReason:      nexum.ChargeConsume,
		}
		s.Charges[id(t1.ID())] = c1
		s.Charges[id(t2.ID())] = c2
		assertStateAccessorsConsistent(t, s, f.g, f.terms.ResourceID, f.terms.Requester, f.terms.Worker, t1.ID())
		if used, err := s.WorkerUsage(f.terms.ResourceID, f.terms.Worker); !errors.Is(err, nexum.ErrChargeAmount) || used != 0 {
			t.Fatalf("WorkerUsage overflow = (%d, %v), want (0, ErrChargeAmount)", used, err)
		}
	})

	t.Run("empty-non-nil-state", func(t *testing.T) {
		s := &State{}
		assertStateAccessorsConsistent(t, s, f.g, f.terms.ResourceID, f.terms.Requester, f.terms.Worker, f.terms.ID())
		if _, err := s.Root(); err != nil {
			t.Fatalf("empty state Root() = %v", err)
		}
		if used, err := s.WorkerUsage(f.terms.ResourceID, f.terms.Worker); err != nil || used != 0 {
			t.Fatalf("empty state WorkerUsage() = (%d, %v)", used, err)
		}
		if avail, err := s.ValidatedAvailableBudget(f.terms.ResourceID, f.terms.Requester); err != nil || avail != 0 {
			t.Fatalf("empty state ValidatedAvailableBudget() = (%d, %v)", avail, err)
		}
	})
}

func TestOpenSQLHostPostgresDialectAndBorrowedDB(t *testing.T) {
	f := setup()
	dsn := fmt.Sprintf("mem:pg-test-%d", memDriverSeq.Add(1))
	registerMemDB(dsn)
	t.Cleanup(func() { unregisterMemDB(dsn) })

	db, err := sql.Open(memDriverName, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	h, err := OpenSQLHost(db, f.g, WithDialect(DialectPostgres))
	if err != nil {
		t.Fatal(err)
	}
	submit(t, h, f.auth("pg-auth"))
	submit(t, h, f.capture(42, "pg-cap"))
	assertBudget(t, h, f, 958, 42)
	// Borrowed DB must remain usable after Host.Close().
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Ping(); err != nil {
		t.Fatalf("borrowed *sql.DB was closed by Host.Close: %v", err)
	}
	// Nil DB rejected cleanly.
	if _, err := OpenSQLHost(nil, f.g); err == nil {
		t.Fatal("expected error on nil *sql.DB")
	}
}

func TestScopeLedgerConservationTransferReclaimAndSignedReceipts(t *testing.T) {
	signer := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub := signer.Public().(ed25519.PublicKey)
	otherSeed := make([]byte, 32)
	otherSeed[0] = 9
	otherPub := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)

	netID, resID := digest("swarm-net"), digest("tokens")
	l, err := NewScopeLedger("swm-root", 1000, netID, resID)
	if err != nil {
		t.Fatal(err)
	}

	// Transfer root -> child-a (400) and root -> child-b (350).
	r1, err := l.Transfer("swm-root", "swm-child-a", 400, signer)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := l.Transfer("swm-root", "swm-child-b", 350, signer)
	if err != nil {
		t.Fatal(err)
	}
	// Over-allocation must fail without mutating state.
	if _, err := l.Transfer("swm-root", "swm-child-c", 251, signer); !errors.Is(err, ErrBudgetCapacity) {
		t.Fatalf("over-allocation transfer got %v, want ErrBudgetCapacity", err)
	}
	if got := l.ChildGrantsTotal(); got != 750 {
		t.Fatalf("ChildGrantsTotal = %d, want 750", got)
	}

	// Reserve 150 on child-a, commit 90 (60 released back to child-a.Available).
	r3, err := l.Reserve("swm-child-a", "task-1", 150, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Reserve("swm-child-a", "task-1", 10, signer); !errors.Is(err, ErrReservationExists) {
		t.Fatalf("duplicate reservation got %v, want ErrReservationExists", err)
	}
	if _, err := l.Commit("task-1", 151, signer); !errors.Is(err, ErrChargeAmount) {
		t.Fatalf("over-commit got %v, want ErrChargeAmount", err)
	}
	r4, err := l.Commit("task-1", 90, signer)
	if err != nil {
		t.Fatal(err)
	}
	if r4.Receipt.Consumed != 90 || r4.Receipt.Released != 60 {
		t.Fatalf("commit receipt mismatch: %+v", r4.Receipt)
	}

	// Reserve 100 on child-b then release it completely.
	r5, err := l.Reserve("swm-child-b", "task-2", 100, signer)
	if err != nil {
		t.Fatal(err)
	}
	r6, err := l.Release("task-2", signer)
	if err != nil {
		t.Fatal(err)
	}
	if r6.Receipt.Released != 100 || r6.Receipt.Consumed != 0 {
		t.Fatalf("release receipt mismatch: %+v", r6.Receipt)
	}

	// Reclaim 100 from child-a back to root, and ReclaimAll from child-b back to root.
	r7, err := l.Reclaim("swm-child-a", "swm-root", 100, signer)
	if err != nil {
		t.Fatal(err)
	}
	r8, err := l.ReclaimAll("swm-child-b", "swm-root", signer)
	if err != nil {
		t.Fatal(err)
	}
	if r8.Receipt.Amount != 350 {
		t.Fatalf("reclaim all amount = %d, want 350", r8.Receipt.Amount)
	}

	// Verify exact balances:
	// root: 1000 - 400 - 350 + 100 + 350 = 700 available, 0 reserved, 0 spent
	// child-a: 400 - 150 + 60 - 100 = 210 available, 0 reserved, 90 spent (total 300)
	// child-b: 0 available, 0 reserved, 0 spent
	rootAcct, _ := l.ScopeBalance("swm-root")
	childA, _ := l.ScopeBalance("swm-child-a")
	childB, _ := l.ScopeBalance("swm-child-b")
	if rootAcct.Available != 700 || childA.Available != 210 || childA.Spent != 90 || childB.Available != 0 {
		t.Fatalf("unexpected balances root=%+v a=%+v b=%+v", rootAcct, childA, childB)
	}
	if err := l.VerifyConservation(); err != nil {
		t.Fatalf("VerifyConservation failed: %v", err)
	}
	if err := l.VerifyReceiptChain(pub); err != nil {
		t.Fatalf("VerifyReceiptChain failed: %v", err)
	}
	if err := l.VerifyReceiptChain(otherPub); !errors.Is(err, ErrChargeSignature) {
		t.Fatalf("wrong pubkey verified chain: %v", err)
	}

	// Verify individual signed receipts and tamper rejection.
	for _, sr := range []SignedScopeReceipt{r1, r2, r3, r4, r5, r6, r7, r8} {
		if err := VerifySignedScopeReceipt(sr, pub); err != nil {
			t.Fatalf("receipt seq %d failed verify: %v", sr.Receipt.Seq, err)
		}
	}
	tampered := r4
	tampered.Receipt.Consumed = 89
	if err := VerifySignedScopeReceipt(tampered, pub); !errors.Is(err, ErrChargeSignature) {
		t.Fatalf("tampered receipt accepted: %v", err)
	}

	// BudgetGrant slice conservation helper check.
	grants := []BudgetGrant{
		{ResourceID: resID, Party: ChargeParty(pub), Amount: 600},
		{ResourceID: resID, Party: ChargeParty(otherPub), Amount: 400},
	}
	if err := VerifyBudgetGrantConservation(1000, grants); err != nil {
		t.Fatalf("exact grant sum rejected: %v", err)
	}
	if err := VerifyBudgetGrantConservation(999, grants); !errors.Is(err, ErrConservation) {
		t.Fatalf("exceeding grant sum got %v, want ErrConservation", err)
	}

	// Concurrent transfers and reservations remain race-free and conserve supply.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resIDStr := fmt.Sprintf("conc-%d", i)
			if _, err := l.Reserve("swm-root", resIDStr, 10, signer); err == nil {
				_, _ = l.Commit(resIDStr, 6, signer)
			}
			_ = l.Snapshot()
		}(i)
	}
	wg.Wait()
	if err := l.VerifyConservation(); err != nil {
		t.Fatalf("post-concurrency VerifyConservation failed: %v", err)
	}
	if err := l.VerifyReceiptChain(pub); err != nil {
		t.Fatalf("post-concurrency VerifyReceiptChain failed: %v", err)
	}
}

func FuzzStateNoPanic(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x02, 0x03})
	f.Add([]byte("corrupt-charge-closure-and-nil-maps"))
	f.Add([]byte{2, 1, 0, 2, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})

	fix := setup()
	baseChargeID := fix.terms.ID()
	amounts := []uint64{0, 1, 37, 63, 100, 101, nexum.MaxChargeAmount, nexum.MaxChargeAmount + 1, ^uint64(0)}
	heights := []uint64{0, 1, 2, 3, 9, 10, 11, ^uint64(0)}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			assertStateAccessorsConsistent(t, nil, fix.g, fix.terms.ResourceID, fix.terms.Requester, fix.terms.Worker, baseChargeID)
			assertStateAccessorsConsistent(t, &State{}, fix.g, fix.terms.ResourceID, fix.terms.Requester, fix.terms.Worker, baseChargeID)
			return
		}
		idx := 0
		nextByte := func() byte {
			b := data[idx%len(data)]
			idx++
			return b
		}
		if nextByte()%16 == 0 {
			assertStateAccessorsConsistent(t, nil, fix.g, fix.terms.ResourceID, fix.terms.Requester, fix.terms.Worker, baseChargeID)
			return
		}

		s := &State{
			Height:      heights[int(nextByte())%len(heights)],
			GenesisHash: fix.g.Hash(),
		}
		if nextByte()&1 == 1 {
			s.Budgets = map[string]BudgetAccount{}
		}
		if nextByte()&1 == 1 {
			s.Charges = map[string]nexum.Charge{}
		}
		if nextByte()&1 == 1 {
			s.Requests = map[string]Request{}
		}

		nBudgets := int(nextByte() % 4)
		for i := 0; i < nBudgets; i++ {
			if s.Budgets == nil {
				s.Budgets = map[string]BudgetAccount{}
			}
			party := fix.terms.Requester
			switch nextByte() % 3 {
			case 1:
				party = fix.terms.Worker
			case 2:
				party = nexum.Party("invalid-party")
			}
			res := fix.terms.ResourceID
			if nextByte()%4 == 0 {
				res = Hash{}
			}
			acct := BudgetAccount{
				ResourceID: res,
				Party:      party,
				Available:  amounts[int(nextByte())%len(amounts)],
				Revision:   heights[int(nextByte())%len(heights)],
			}
			key := accountKey(res, party)
			if nextByte()%4 == 0 {
				key = fmt.Sprintf("corrupt-budget-%d", i)
			}
			s.Budgets[key] = acct
		}

		var probeID = baseChargeID
		nCharges := int(nextByte() % 4)
		for i := 0; i < nCharges; i++ {
			if s.Charges == nil {
				s.Charges = map[string]nexum.Charge{}
			}
			terms := fix.terms
			terms.RequesterNonce = digest(fmt.Sprintf("fuzz-%d-%d", i, nextByte()%4))
			if nextByte()%5 == 0 {
				terms.Version = uint32(nextByte() % 3)
			}
			if nextByte()%3 == 0 {
				terms.Mode = nexum.ChargeFixed
			} else if nextByte()%7 == 0 {
				terms.Mode = nexum.ChargeMode(nextByte())
			}
			terms.MaxAmount = amounts[int(nextByte())%len(amounts)]
			terms.ExpiresAtHeight = heights[int(nextByte())%len(heights)]
			if nextByte()%8 == 0 {
				terms.Worker = terms.Requester
			}

			var consumedPtr, releasedPtr *uint64
			if nextByte()%3 != 0 {
				v := amounts[int(nextByte())%len(amounts)]
				consumedPtr = &v
			}
			if nextByte()%3 != 0 {
				v := amounts[int(nextByte())%len(amounts)]
				releasedPtr = &v
			}

			c := nexum.Charge{
				Terms:            terms,
				Status:           nexum.ChargeStatus(nextByte() % 5),
				Revision:         uint64(nextByte() % 4),
				ReservedAtHeight: heights[int(nextByte())%len(heights)],
				ClosedAtHeight:   heights[int(nextByte())%len(heights)],
				Consumed:         consumedPtr,
				Released:         releasedPtr,
				CloseReason:      nexum.ChargeAction(nextByte() % 6),
			}
			cid := terms.ID()
			probeID = cid
			key := id(cid)
			if nextByte()%4 == 0 {
				key = fmt.Sprintf("wrong-charge-key-%d", i)
			}
			s.Charges[key] = c
		}

		assertStateAccessorsConsistent(t, s, fix.g, fix.terms.ResourceID, fix.terms.Requester, fix.terms.Worker, probeID)
	})
}
