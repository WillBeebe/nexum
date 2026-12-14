package nex_test

import (
	"crypto/subtle"
	"encoding/base64"
	"os"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

// TestTwoHalves exercises local consent. A neighbor's refusal closes one
// invitation. The two other participants can still agree with each other.
func TestTwoHalves(t *testing.T) {
	left, right, neighbor := newIdentity(t), newIdentity(t), newIdentity(t)
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	invite := func(from, to nex.Identity, text string) (nex.Record, []byte) {
		t.Helper()
		offer, key, err := nex.Seal(from, publicOf(t, to), []byte(text), "Read together?", now, now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return nex.Record{Offer: offer}, key
	}

	separate, key := invite(left, neighbor, "An independent invitation")
	defer clear(key)
	no, err := nex.Decide(neighbor, separate.Offer, "reject", now)
	if err != nil {
		t.Fatal(err)
	}
	separate, err = separate.ApplyDecision(no, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nex.WrapKey(left, separate.Offer, no, key); err == nil {
		t.Fatal("released a key after refusal")
	}
	changed, err := nex.Decide(neighbor, separate.Offer, "agree", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := separate.ApplyDecision(changed, now.Add(time.Minute)); err == nil {
		t.Fatal("reversed a refusal without a new invitation")
	}

	exchange := func(from, to nex.Identity, share string) []byte {
		t.Helper()
		record, key := invite(from, to, share)
		defer clear(key)
		if _, err := record.ApplyDecision(no, now); err == nil {
			t.Fatal("accepted a decision from an unrelated agreement")
		}
		yes, err := nex.Decide(to, record.Offer, "agree", now)
		if err != nil {
			t.Fatal(err)
		}
		record, err = record.ApplyDecision(yes, now)
		if err != nil {
			t.Fatal(err)
		}
		if record.State(now) != "accepted" {
			t.Fatal("missing consent before release")
		}
		if _, err := nex.Open(to, record); err == nil {
			t.Fatal("opened before the sender released the key")
		}
		release, err := nex.WrapKey(from, record.Offer, yes, key)
		if err != nil {
			t.Fatal(err)
		}
		record, err = record.ApplyReleaseAt(release, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nex.Open(neighbor, record); err == nil {
			t.Fatal("another participant opened the share")
		}
		raw, err := nex.Open(to, record)
		if err != nil {
			t.Fatal(err)
		}
		part, err := base64.StdEncoding.DecodeString(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		return part
	}

	// Two public XOR shares of a dedication. Both are in this fixture, so
	// anyone with the source can reconstruct it. Neither is a credential.
	a := exchange(left, right, "unwq1cmuwkelT6X+Lt9yjN+5mFpL+KY+yI79Ne7TEgbcrBQuMZUAC7RjueswLHoiJ1g=")
	b := exchange(right, left, "81xCsKXK4iaFIsSKTbdS7bHduCMkjYZcuuGIUoanMnK0yTRIROduatcGl+HSrO4Ccis=")
	if err := separate.Verify(); err != nil {
		t.Fatal(err)
	}
	if separate.State(now) != "rejected" {
		t.Fatal("the independent refusal did not stand")
	}
	if len(a) != len(b) {
		t.Fatal("unequal share lengths")
	}
	together := make([]byte, len(a))
	subtle.XORBytes(together, a, b)
	if nex.Hash(string(together)) != "0a2d1294b11cad06b4a0e86a679e1782fe23d67b4facc92eb3582d47fa4abc25" {
		t.Fatal("the two halves no longer agree")
	}
	if os.Getenv("NEXUM_TOGETHER") == "1" {
		t.Logf("\n%s", together)
	}
}
