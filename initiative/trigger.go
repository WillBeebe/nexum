package initiative

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Trigger identifies a condition that can activate an opportunity.
type Trigger struct {
	Kind, Ref string
}

// Valid reports whether t uses a supported kind and canonical reference.
func (t Trigger) Valid() bool {
	switch t.Kind {
	case "source", "reply":
		return validLabel(t.Ref)
	case "date":
		_, ok := parseDate(t.Ref)
		return ok
	default:
		return false
	}
}

// Match reports whether a valid trigger matches event at time at.
func (t Trigger) Match(event Trigger, at time.Time) bool {
	switch t.Kind {
	case "source", "reply":
		return validLabel(t.Ref) && t == event
	case "date":
		due, ok := parseDate(t.Ref)
		return ok && event == Trigger{} && !at.Before(due)
	default:
		return false
	}
}

// Namespace separates otherwise identical opportunities in different journals.
type Namespace string

const Default Namespace = "nex.initiative/v1"

// Opportunity returns the lowercase hex SHA-256 digest for the given inputs.
func Opportunity(owner, id string, t Trigger, revision string) string {
	return Default.Opportunity(owner, id, t, revision)
}

// Opportunity preserves the hash domain of a pinned journal.
func (ns Namespace) Opportunity(owner, id string, t Trigger, revision string) string {
	payload, err := json.Marshal([6]string{string(ns), owner, id, t.Kind, t.Ref, revision})
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func validLabel(s string) bool {
	if len(s) == 0 || len(s) > 80 {
		return false
	}
	if !isLowerAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if !isLowerAlnum(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func isLowerAlnum(b byte) bool {
	return ('a' <= b && b <= 'z') || ('0' <= b && b <= '9')
}

func parseDate(s string) (time.Time, bool) {
	if len(s) != 20 {
		return time.Time{}, false
	}
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z' {
		return time.Time{}, false
	}
	for i := 0; i < 20; i++ {
		if i == 4 || i == 7 || i == 10 || i == 13 || i == 16 || i == 19 {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return time.Time{}, false
		}
	}
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil || ts.Year() < 1 || ts.Year() > 9999 {
		return time.Time{}, false
	}
	if ts.UTC().Format(time.RFC3339) != s {
		return time.Time{}, false
	}
	return ts.UTC(), true
}
