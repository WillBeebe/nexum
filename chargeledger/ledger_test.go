package chargeledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func digest(s string) Hash { return ChargeDigest("test", []byte(s)) }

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

func TestScopeLedgerValidationAndErrorPaths(t *testing.T) {
	netID, resID := digest("swarm-net"), digest("tokens")
	if _, err := NewScopeLedger("", 100, netID, resID); !errors.Is(err, ErrScopeInvalid) {
		t.Fatalf("empty rootScope got %v, want ErrScopeInvalid", err)
	}
	if _, err := NewScopeLedger("root", 0, netID, resID); !errors.Is(err, ErrChargeAmount) {
		t.Fatalf("zero supply got %v, want ErrChargeAmount", err)
	}
	if _, err := NewScopeLedger("root", MaxChargeAmount+1, netID, resID); !errors.Is(err, ErrChargeAmount) {
		t.Fatalf("oversize supply got %v, want ErrChargeAmount", err)
	}

	l, err := NewScopeLedger("root", 500, netID, resID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Transfer("root", "root", 10, nil); !errors.Is(err, ErrScopeInvalid) {
		t.Fatalf("self transfer got %v, want ErrScopeInvalid", err)
	}
	if _, err := l.Transfer("missing", "child", 10, nil); !errors.Is(err, ErrScopeUnknown) {
		t.Fatalf("unknown source transfer got %v, want ErrScopeUnknown", err)
	}
	if _, err := l.Reclaim("root", "nonexistent", 10, nil); !errors.Is(err, ErrScopeUnknown) {
		t.Fatalf("reclaim to nonexistent target got %v, want ErrScopeUnknown", err)
	}
	if _, err := l.ReclaimAll("missing", "root", nil); !errors.Is(err, ErrScopeUnknown) {
		t.Fatalf("ReclaimAll unknown source got %v, want ErrScopeUnknown", err)
	}
	if _, err := l.Transfer("root", "empty-child", 50, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Reclaim("empty-child", "root", 50, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.ReclaimAll("empty-child", "root", nil); !errors.Is(err, ErrBudgetCapacity) {
		t.Fatalf("ReclaimAll empty scope got %v, want ErrBudgetCapacity", err)
	}
	if _, err := l.Reserve("unknown", "r1", 10, nil); !errors.Is(err, ErrScopeUnknown) {
		t.Fatalf("Reserve unknown scope got %v, want ErrScopeUnknown", err)
	}
	if _, err := l.Reserve("root", "", 10, nil); !errors.Is(err, ErrScopeInvalid) {
		t.Fatalf("Reserve empty id got %v, want ErrScopeInvalid", err)
	}
	if _, err := l.Reserve("root", "r1", 0, nil); !errors.Is(err, ErrChargeAmount) {
		t.Fatalf("Reserve zero amount got %v, want ErrChargeAmount", err)
	}
	if _, err := l.Reserve("root", "r1", 10, []byte("short")); !errors.Is(err, ErrChargeSignature) {
		t.Fatalf("Reserve bad signer got %v, want ErrChargeSignature", err)
	}
	if _, err := l.Commit("missing", 0, nil); !errors.Is(err, ErrReservationNotFnd) {
		t.Fatalf("Commit unknown got %v, want ErrReservationNotFnd", err)
	}
	if _, err := l.Release("missing", nil); !errors.Is(err, ErrReservationNotFnd) {
		t.Fatalf("Release unknown got %v, want ErrReservationNotFnd", err)
	}
	if err := VerifyBudgetGrantConservation(MaxChargeAmount+1, nil); !errors.Is(err, ErrChargeAmount) {
		t.Fatalf("rootMax overflow got %v, want ErrChargeAmount", err)
	}
	if err := VerifyBudgetGrantConservation(MaxChargeAmount, []BudgetGrant{{Amount: MaxChargeAmount}, {Amount: 1}}); !errors.Is(err, ErrChargeAmount) {
		t.Fatalf("grant sum overflow got %v, want ErrChargeAmount", err)
	}

	// Verify ChargeDigest uses length-prefixed SHA-256 directly.
	const dom = "chargeledger/sha256/check"
	msg := []byte("vector")
	var raw []byte
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(dom)))
	raw = append(raw, hdr[:]...)
	raw = append(raw, dom...)
	binary.BigEndian.PutUint32(hdr[:], uint32(len(msg)))
	raw = append(raw, hdr[:]...)
	raw = append(raw, msg...)
	if got, want := ChargeDigest(dom, msg), Hash(sha256.Sum256(raw)); got != want {
		t.Fatalf("ChargeDigest = %x, want SHA-256 %x", got, want)
	}
}
