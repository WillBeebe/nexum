package initiative

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTrigger(t *testing.T) {
	mk := func(k, r string) Trigger { return Trigger{Kind: k, Ref: r} }
	due := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	loc := time.FixedZone("X", -5*3600)
	ns := time.Nanosecond
	var z Trigger
	d := mk("date", "2026-06-15T12:00:00Z")
	s := mk("source", "a")
	r := mk("reply", "a")
	o := mk("other", "a")

	chk := func(tr Trigger, want bool) {
		if got := tr.Valid(); got != want {
			t.Errorf("%+v valid=%v", tr, got)
		}
	}
	a80 := strings.Repeat("a", 80)
	good := []string{"a", "0", "a0._-z9", "9._-", a80}
	bad := []string{"", a80 + "a", ".a", "_a", "-a", "A", "aB", "a/b", "a b", "a\n", "caf\u00e9"}
	for _, k := range []string{"source", "reply"} {
		for _, v := range good {
			chk(mk(k, v), true)
		}
		for _, v := range bad {
			chk(mk(k, v), false)
		}
	}
	for _, tr := range []Trigger{
		mk("", "a"), mk("SOURCE", "a"), mk("Date", d.Ref), o, mk("source ", "a"),
	} {
		chk(tr, false)
	}
	for _, v := range []string{
		"0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z",
		"2024-02-29T12:34:56Z", "2000-02-29T00:00:00Z",
	} {
		chk(mk("date", v), true)
	}
	for _, v := range []string{
		"", "0000-01-01T00:00:00Z", "10000-01-01T00:00:00Z",
		"2023-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-04-31T00:00:00Z",
		"2026-13-01T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T23:59:60Z",
		"2026-01-01T00:00:00.0Z", "2026-01-01T00:00:00+00:00",
		"2026-01-01t00:00:00Z", "2026-01-01T00:00:00z", "2026-01-01 00:00:00Z",
		"2026-1-01T00:00:00Z", "2026-01-01T00:00:00Z ",
	} {
		chk(mk("date", v), false)
	}

	m := func(a, b Trigger, at time.Time, want bool) {
		if got := a.Match(b, at); got != want {
			t.Errorf("%+v match %+v=%v", a, b, got)
		}
	}
	bs := mk("source", "BAD")
	m(s, s, time.Time{}, true)
	m(r, r, due, true)
	m(s, r, due, false)
	m(s, mk("source", "b"), due, false)
	m(s, z, due, false)
	m(z, z, due, false)
	m(bs, bs, due, false)
	m(mk("date", "2023-02-29T00:00:00Z"), z, due, false)
	m(o, o, due, false)
	m(d, z, due.Add(-ns), false)
	m(d, z, due, true)
	m(d, z, due.Add(ns), true)
	m(d, z, due.In(loc), true)
	m(d, z, due.Add(-ns).In(loc), false)
	m(d, d, due, false)
	m(d, s, due, false)
	m(d, mk("date", ""), due, false)

	in := [][5]string{
		{"o", "q", "source", "a", "r"},
		{"o2", "q", "source", "a", "r"},
		{"o", "q2", "source", "a", "r"},
		{"o", "q", "reply", "a", "r"},
		{"o", "q", "source", "b", "r"},
		{"o", "q", "source", "a", "r2"},
		{"oq", "", "source", "a", "r"},
		{"o", "q", "sourcea", "", "r"},
		{"o", "q", "source", "ar", ""},
		{"o", `q","source`, "", "a", "r"},
		{"o", "q", "date", d.Ref, "r"},
		{"", "", "", "", ""},
	}
	seen := map[string]int{}
	for i, c := range in {
		tr := mk(c[2], c[3])
		got := Opportunity(c[0], c[1], tr, c[4])
		if got != Opportunity(c[0], c[1], tr, c[4]) {
			t.Fatalf("%d: nondet", i)
		}
		b, err := json.Marshal([6]string{"nex.initiative/v1", c[0], c[1], c[2], c[3], c[4]})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if want := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%d: %s != %s", i, got, want)
		}
		if p, ok := seen[got]; ok {
			t.Errorf("%d dup %d", i, p)
		}
		seen[got] = i
	}
}
