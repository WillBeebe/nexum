package initiative

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/initiative/internal/initiativecore"
)

// Trigger identifies a condition that can activate an opportunity.
type Trigger struct {
	Kind, Ref string
}

func (t Trigger) toCore() initiativecore.TriggerSpec {
	return initiativecore.TriggerSpec{Kind: t.Kind, Ref: t.Ref}
}

func (t Trigger) toSafeCore() initiativecore.TriggerSpec {
	if len(t.Kind) > 32 || !utf8.ValidString(t.Kind) || len(t.Ref) > 128 || !utf8.ValidString(t.Ref) {
		return initiativecore.TriggerSpec{Kind: "__invalid__", Ref: ""}
	}
	return initiativecore.TriggerSpec{Kind: t.Kind, Ref: t.Ref}
}

func toDateParts(at time.Time) initiativecore.DateParts {
	u := at.UTC()
	return initiativecore.DateParts{
		Year:   int64(u.Year()),
		Month:  int64(u.Month()),
		Day:    int64(u.Day()),
		Hour:   int64(u.Hour()),
		Minute: int64(u.Minute()),
		Second: int64(u.Second()),
	}
}

// Valid reports whether t uses a supported kind and canonical reference.
func (t Trigger) Valid() bool {
	ok, err := initiativecore.TryTriggerValid(t.toCore())
	return err == nil && ok
}

// Match reports whether a valid trigger matches event at time at.
func (t Trigger) Match(event Trigger, at time.Time) bool {
	ok, err := initiativecore.TryTriggerMatch(t.toCore(), event.toCore(), toDateParts(at))
	return err == nil && ok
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
