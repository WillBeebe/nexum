package message

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestV202_VerifyConversationOrderRejectsSplicingMismatchDanglingAndDuplicates
// verifies BUG-17: VerifyConversationOrder requires consistent ConversationID,
// ReplyChain matching ReplyTo in the same conversation, non-dangling ReplyTo,
// no duplicates, and no reply cycles.
func TestV202_VerifyConversationOrderRejectsSplicingMismatchDanglingAndDuplicates(t *testing.T) {
	a, b, c, d := identity(t), identity(t), identity(t), identity(t)
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	conv1Root, _, err := Seal(a, public(t, b), []byte("hello conv 1"), "conv1", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	conv1Second, _, err := SealWithOptions(b, public(t, a), []byte("reply conv 1"), "reply1", now, now.Add(time.Hour), SendOptions{
		ConversationID: conv1Root.Terms.ConversationID,
		ReplyTo:        conv1Root.Terms.ID,
		ReplyChain:     ReplyChainHash(Record{Offer: conv1Root}),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Valid reply without optional ReplyChain still passes.
	conv1LegacyReply, _, err := SealWithOptions(a, public(t, b), []byte("no-chain reply"), "reply2", now, now.Add(time.Hour), SendOptions{
		ConversationID: conv1Root.Terms.ConversationID,
		ReplyTo:        conv1Second.Terms.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConversationOrder([]Record{{Offer: conv1Root}, {Offer: conv1Second}, {Offer: conv1LegacyReply}}); err != nil {
		t.Fatalf("valid conversation rejected: %v", err)
	}

	// Conversation 2 (unrelated parties, distinct ConversationID).
	conv2Root, _, err := Seal(c, public(t, d), []byte("hello conv 2"), "conv2", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Cross-conversation splice: claims conv2 ConversationID and ReplyTo conv2Root,
	// yet ReplyChain points to conv1Root in a different conversation.
	crossReply, _, err := SealWithOptions(c, public(t, d), []byte("spliced"), "splice", now, now.Add(time.Hour), SendOptions{
		ConversationID: conv2Root.Terms.ConversationID,
		ReplyTo:        conv2Root.Terms.ID,
		ReplyChain:     ReplyChainHash(Record{Offer: conv1Root}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConversationOrder([]Record{{Offer: conv1Root}, {Offer: conv2Root}, {Offer: crossReply}}); err == nil {
		t.Fatal("VerifyConversationOrder accepted cross-conversation splice")
	}

	// Same-conversation ReplyTo / ReplyChain mismatch.
	mismatchedReply, _, err := SealWithOptions(a, public(t, b), []byte("mismatch"), "mismatch", now, now.Add(time.Hour), SendOptions{
		ConversationID: conv1Root.Terms.ConversationID,
		ReplyTo:        conv1Second.Terms.ID,
		ReplyChain:     ReplyChainHash(Record{Offer: conv1Root}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConversationOrder([]Record{{Offer: conv1Root}, {Offer: conv1Second}, {Offer: mismatchedReply}}); err == nil {
		t.Fatal("VerifyConversationOrder accepted ReplyTo/ReplyChain mismatch in same conversation")
	}

	// ReplyChain without ReplyTo.
	chainWithoutReplyTo, _, err := SealWithOptions(b, public(t, a), []byte("no reply_to"), "no-rt", now, now.Add(time.Hour), SendOptions{
		ConversationID: conv1Root.Terms.ConversationID,
		ReplyChain:     ReplyChainHash(Record{Offer: conv1Root}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConversationOrder([]Record{{Offer: conv1Root}, {Offer: chainWithoutReplyTo}}); err == nil {
		t.Fatal("VerifyConversationOrder accepted ReplyChain without matching ReplyTo")
	}

	// Dangling ReplyTo with empty ReplyChain.
	danglingReplyTo, _, err := SealWithOptions(a, public(t, b), []byte("orphan"), "orphan", now, now.Add(time.Hour), SendOptions{
		ConversationID: conv1Root.Terms.ConversationID,
		ReplyTo:        strings.Repeat("f", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConversationOrder([]Record{{Offer: conv1Root}, {Offer: danglingReplyTo}}); err == nil {
		t.Fatal("VerifyConversationOrder accepted dangling ReplyTo")
	}

	// Duplicate record.
	if err := VerifyConversationOrder([]Record{{Offer: conv1Root}, {Offer: conv1Root}}); err == nil {
		t.Fatal("VerifyConversationOrder accepted duplicate record")
	}

	// Unrelated conversations with no ReplyChain/ReplyTo still rejected.
	if err := VerifyConversationOrder([]Record{{Offer: conv1Root}, {Offer: conv2Root}}); err == nil {
		t.Fatal("VerifyConversationOrder accepted mixed ConversationIDs")
	}
}

// TestV202_DecideValidatesBeforeSigningAndReturnsZeroOnError verifies BUG-34:
// Decide validates the Offer and all inputs before signing and returns a zero
// Decision{} on any error so no recipient signature is ever created or leaked.
func TestV202_DecideValidatesBeforeSigningAndReturnsZeroOnError(t *testing.T) {
	a, b := identity(t), identity(t)
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	// (1) Forged offer (bad sender signature, invalid ciphertext).
	forgedOffer := Offer{
		Terms: Terms{
			Kind:      Kind,
			ID:        strings.Repeat("a", 64),
			Sender:    public(t, a),
			Recipient: public(t, b),
			CreatedAt: now,
			ExpiresAt: now.Add(time.Hour),
		},
		Signature: make([]byte, ed25519.SignatureSize),
	}
	d, err := Decide(b, forgedOffer, "agree", now.Add(time.Second))
	if err == nil {
		t.Fatal("Decide succeeded on forged offer")
	}
	if len(d.Signature) != 0 || d.EnvelopeHash != "" || d.Action != "" {
		t.Fatalf("Decide leaked non-zero Decision on forged offer error: %+v", d)
	}

	// (2) Valid offer with invalid action or pre-CreatedAt timestamp returns zero Decision.
	validOffer, _, err := Seal(a, public(t, b), []byte("hello"), "hi", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := Decide(b, validOffer, "maybe", now.Add(time.Second)); err == nil || len(d.Signature) != 0 || d.EnvelopeHash != "" {
		t.Fatalf("Decide invalid action: d=%+v err=%v", d, err)
	}
	if d, err := Decide(b, validOffer, "agree", now.Add(-time.Second)); err == nil || len(d.Signature) != 0 || d.EnvelopeHash != "" {
		t.Fatalf("Decide before CreatedAt: d=%+v err=%v", d, err)
	}

	// (3) Signed offer with legacy empty or unknown KeySuite returns zero Decision.
	for _, suite := range []string{"", "unsupported"} {
		legacy := validOffer
		legacy.Terms.KeySuite = suite
		legacy.Signature = sign(a, "offer", legacy.unsigned())
		if d, err := Decide(b, legacy, "agree", now.Add(time.Second)); !errors.Is(err, ErrInvalid) || len(d.Signature) != 0 || d.EnvelopeHash != "" {
			t.Fatalf("Decide(%q suite) leaked or accepted: d=%+v err=%v", suite, d, err)
		}
	}
}

// TestV202_RecordStateRespectsReleaseByExpiry verifies BUG-40: Record.State(now)
// reports "expired" at and after Offer.Terms.ReleaseBy when agreed but unreleased,
// while remaining "accepted" before ReleaseBy and "key-released" once released.
func TestV202_RecordStateRespectsReleaseByExpiry(t *testing.T) {
	a, b := identity(t), identity(t)
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	expiry := now.Add(5 * time.Minute)
	releaseBy := expiry.Add(5 * time.Minute)

	o, key, err := SealWithReleaseBy(a, public(t, b), []byte("secret"), "open", now, expiry, releaseBy, SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decide(b, o, "agree", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := (Record{Offer: o}).ApplyDecision(d, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rel, err := WrapKey(a, o, d, key)
	if err != nil {
		t.Fatal(err)
	}

	if got := rec.State(releaseBy.Add(-time.Nanosecond)); got != "accepted" {
		t.Fatalf("State before ReleaseBy = %q, want accepted", got)
	}
	if got := rec.State(releaseBy); got != "expired" {
		t.Fatalf("State at exact ReleaseBy = %q, want expired", got)
	}
	if got := rec.State(releaseBy.Add(time.Hour)); got != "expired" {
		t.Fatalf("State after ReleaseBy = %q, want expired", got)
	}
	if _, err := rec.ApplyReleaseAt(rel, releaseBy); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired at ReleaseBy, got %v", err)
	}

	// Once released before ReleaseBy, state remains "key-released" even past ReleaseBy.
	released, err := rec.ApplyReleaseAt(rel, releaseBy.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if got := released.State(releaseBy.Add(time.Hour)); got != "key-released" {
		t.Fatalf("released State after ReleaseBy = %q, want key-released", got)
	}
}
