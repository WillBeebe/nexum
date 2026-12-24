package message

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/message/internal/messagew5"
)

func TestMessageW5BoundaryAndParity(t *testing.T) {
	// validHash accepts exact 64 lowercase hex, rejects 63/65/uppercase/non-hex/oversized.
	h64 := strings.Repeat("a0", 32)
	if !validHash(h64) {
		t.Fatal("expected valid 64 hex hash")
	}
	for _, bad := range []string{"", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("A", 64), strings.Repeat("g", 64), strings.Repeat("a", 512)} {
		if validHash(bad) {
			t.Fatalf("validHash unexpectedly accepted %q", bad)
		}
	}

	// supportedKeySuite exact vs oversized without trap.
	if !supportedKeySuite(HPKESuite) {
		t.Fatal("expected HPKESuite supported")
	}
	if supportedKeySuite(strings.Repeat("X", 256)) {
		t.Fatal("oversized key suite should be rejected cleanly")
	}

	// Offer ciphertext bounds: 28 and 65564 pass Fari shape check, 27 and 65565 fail.
	a, b := identity(t), identity(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	oMax, _, err := Seal(a, public(t, b), make([]byte, MaxText), strings.Repeat("i", MaxInvitation), now, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Seal at MaxText & MaxInvitation failed: %v", err)
	}
	if err := oMax.Verify(); err != nil {
		t.Fatalf("Verify at MaxText & MaxInvitation failed: %v", err)
	}
	if _, _, err := Seal(a, public(t, b), make([]byte, MaxText+1), "inv", now, now.Add(time.Hour)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Seal above MaxText got %v, want ErrInvalid", err)
	}

	// AllZero32 check.
	if ok, err := messagew5.TryAllZero32(make([]byte, 32)); err != nil || !ok {
		t.Fatalf("TryAllZero32(zeros) = %v, %v", ok, err)
	}
	nz := make([]byte, 32)
	nz[31] = 1
	if ok, err := messagew5.TryAllZero32(nz); err != nil || ok {
		t.Fatalf("TryAllZero32(non-zero) = %v, %v", ok, err)
	}

	// VerifyConversationOrder cycle detection via messagew5.
	h1 := strings.Repeat("1", 64)
	h2 := strings.Repeat("2", 64)
	h3 := strings.Repeat("3", 64)
	h4 := strings.Repeat("4", 64)
	res, err := messagew5.TryVerifyConversationOrder([]messagew5.ConvRecordMeta{
		{Verified: true, ConvId: h1, OfferHash: h2, Id: h1, ReplyTo: h3},
		{Verified: true, ConvId: h1, OfferHash: h4, Id: h3, ReplyTo: h1},
	})
	if err != nil || res.Ok || res.ErrCode != "reply_cycle" {
		t.Fatalf("expected reply_cycle, got res=%+v err=%v", res, err)
	}

	// NewTradeAudit valid vs invalid.
	ta, err := NewTradeAudit(h1, TradeAudit{TradeID: h2, AttemptID: h3, HeadHash: h4, Disposition: "blocked"})
	if err != nil || ta.PriorTrade != h2 {
		t.Fatalf("NewTradeAudit failed: %+v err=%v", ta, err)
	}
	if _, err := NewTradeAudit("bad", TradeAudit{TradeID: h2, AttemptID: h3, HeadHash: h4, Disposition: "blocked"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewTradeAudit bad id got %v, want ErrInvalid", err)
	}
}
