package nex

import (
	"fmt"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

const (
	// MaxProtocolV3TextBytes is the maximum byte length allowed for Protocol v3
	// narrative text fields such as GradedReview.Assessment, StageReport.Summary,
	// and speculative attempt summaries and reasons.
	MaxProtocolV3TextBytes = maxProtocolV3TextBytes

	// MaxProtocolV3ModelFamilyBytes is the maximum byte length allowed for
	// ModelFamily identifiers in Protocol v3 reviews, reports, and attempts.
	MaxProtocolV3ModelFamilyBytes = 128
)

// ValidationError is a structured diagnostic error wrapping a canonical Nexum
// sentinel error with field path, numeric bounds (when applicable), reason, and
// actionable remediation hint.
type ValidationError struct {
	Sentinel error
	Field    string
	Actual   int64
	Limit    int64
	Reason   string
	Hint     string
}

// Error returns a concise diagnostic message including Sentinel.Error() (if
// non-nil), Field, Reason, non-zero Actual/Limit bounds, and non-empty Hint.
func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	if e.Sentinel != nil {
		b.WriteString(e.Sentinel.Error())
	} else {
		b.WriteString("nex: validation failed")
	}
	if e.Field != "" {
		b.WriteString(": field=")
		b.WriteString(e.Field)
	}
	if e.Reason != "" {
		b.WriteString(": ")
		b.WriteString(e.Reason)
	}
	hasBounds := e.Actual != 0 || e.Limit != 0
	if hasBounds || e.Hint != "" {
		b.WriteString(" (")
		wrote := false
		if e.Actual != 0 {
			fmt.Fprintf(&b, "actual=%d", e.Actual)
			wrote = true
		}
		if e.Limit != 0 {
			if wrote {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "limit=%d", e.Limit)
			wrote = true
		}
		if e.Hint != "" {
			if wrote {
				b.WriteString("; ")
			}
			b.WriteString("hint: ")
			b.WriteString(e.Hint)
		}
		b.WriteByte(')')
	}
	return b.String()
}

// Unwrap returns the wrapped canonical sentinel error so errors.Is matches
// against Sentinel (and any error Sentinel itself wraps).
func (e *ValidationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Sentinel
}

func newValidationError(sentinel error, field, reason, hint string) error {
	return &ValidationError{
		Sentinel: sentinel,
		Field:    field,
		Reason:   reason,
		Hint:     hint,
	}
}

func newBoundValidationError(sentinel error, field string, actual, limit int64, reason, hint string) error {
	return &ValidationError{
		Sentinel: sentinel,
		Field:    field,
		Actual:   actual,
		Limit:    limit,
		Reason:   reason,
		Hint:     hint,
	}
}

func fieldCheckErr(sentinel error, field, hint, fallback string, res nexw5.FieldCheckResult, err error) error {
	if err != nil {
		return newValidationError(sentinel, field, fallback, hint)
	}
	if res.Ok {
		return nil
	}
	if res.HasBounds {
		return newBoundValidationError(sentinel, field, res.Actual, res.Limit, res.Reason, hint)
	}
	return newValidationError(sentinel, field, res.Reason, hint)
}

func boundedUTF8Sample(s string, maxBytes int, ok bool) string {
	if ok && len(s) <= maxBytes {
		return s
	}
	return ""
}

func validUTF8NoControlUnbounded(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validUTF8NoNULUnbounded(s string) bool {
	return utf8.ValidString(s) && strings.IndexByte(s, 0) < 0
}

func validateAccordIDField(sentinel error, field, value, hint string) error {
	if validAccordID(value) {
		return nil
	}
	okUTF8 := utf8.ValidString(value)
	res, err := nexw5.TryValidateAccordIdField(okUTF8, int64(len(value)), boundedUTF8Sample(value, MaxProtocolV3ModelFamilyBytes, okUTF8))
	return fieldCheckErr(sentinel, field, hint, "invalid identifier", res, err)
}

func validateAccordTextField(sentinel error, field, value, hint string) error {
	if validAccordText(value) {
		return nil
	}
	noCtrl := validUTF8NoControlUnbounded(value)
	res, err := nexw5.TryValidateAccordTextField(noCtrl, int64(len(value)), boundedUTF8Sample(value, maxProtocolV3TextBytes, noCtrl))
	return fieldCheckErr(sentinel, field, hint, "invalid text", res, err)
}

func validateUTF8TextField(sentinel error, field, value string, allowEmpty bool, maxBytes int, emptyHint, overLimitHint string) error {
	res, err := nexw5.TryValidateUtf8TextField(validUTF8NoNULUnbounded(value), int64(len(value)), allowEmpty, int64(maxBytes))
	hint := emptyHint
	if err != nil || res.Code == 1 {
		hint = "remove invalid UTF-8 or NUL bytes"
	} else if res.Code == 3 {
		hint = overLimitHint
	}
	return fieldCheckErr(sentinel, field, hint, "must be valid UTF-8 without NUL bytes", res, err)
}

func validateModelFamilyField(sentinel error, field, value string) error {
	res, err := nexw5.TryValidateModelFamilyField(validUTF8NoControlUnbounded(value), int64(len(value)))
	hint := "keep model_family <= 128 bytes"
	if err != nil || res.Code == 1 {
		hint = "remove invalid UTF-8, NUL, or control characters from model_family"
	}
	return fieldCheckErr(sentinel, field, hint, "must be valid UTF-8 without NUL or control characters", res, err)
}

func validateProtocolHashField(sentinel error, field, value, hint string) error {
	res, err := nexw5.TryValidateProtocolHashField(int64(len(value)), protocolHash(value))
	return fieldCheckErr(sentinel, field, hint, "must be a 64-char lowercase hex SHA-256 digest", res, err)
}

func validateScoreField(sentinel error, field string, score float64) error {
	isNaN, isInf := math.IsNaN(score), math.IsInf(score, 0)
	safe := score
	if isNaN || isInf {
		safe = 0
	}
	if res, err := nexw5.TryValidateScoreField(isNaN, isInf, safe); err != nil || !res.Ok {
		return newValidationError(sentinel, field, fmt.Sprintf("must be finite in [0.0, 1.0], got %v", score), "set score between 0.0 and 1.0")
	}
	return nil
}

func validatePositiveTimestamp(sentinel error, field string, ts int64) error {
	if res, err := nexw5.TryValidatePositiveTimestamp(ts); err != nil || !res.Ok {
		return newBoundValidationError(sentinel, field, ts, 1, fmt.Sprintf("must be > 0, got %d", ts), "provide a positive timestamp")
	}
	return nil
}

func toNexw5HashSliceEntries(ss []string) []nexw5.HashSliceEntry {
	entries := make([]nexw5.HashSliceEntry, len(ss))
	for i, s := range ss {
		valid := protocolHash(s)
		entries[i] = nexw5.HashSliceEntry{Val: boundedUTF8Sample(s, 64, valid), Empty: len(s) == 0, ValidHex: valid}
	}
	return entries
}

func mapHashSliceResult(sentinel error, field string, ss []string, offset int, res nexw5.HashSliceResult) error {
	if res.Ok {
		return nil
	}
	idx := offset + int(res.FailIndex)
	switch res.Code {
	case 1:
		return newBoundValidationError(sentinel, field, res.Actual, res.Limit, "exceeds max entry count", fmt.Sprintf("keep %s <= %d entries", field, res.Limit))
	case 2:
		return newValidationError(sentinel, fmt.Sprintf("%s[%d]", field, idx), "must not be empty (expected 64-char lowercase hex SHA-256 digest)", "use valid Public.ID() 64-char lowercase hex digests")
	case 3:
		return newValidationError(sentinel, fmt.Sprintf("%s[%d]", field, idx), "must be a 64-char lowercase hex SHA-256 digest", "use valid Public.ID() 64-char lowercase hex digests")
	case 4:
		return newValidationError(sentinel, fmt.Sprintf("%s[%d]", field, idx), fmt.Sprintf("duplicate actor id %s", ss[idx]), "deduplicate actor IDs")
	default:
		return newValidationError(sentinel, field, "invalid hash slice", "use valid Public.ID() 64-char lowercase hex digests")
	}
}

func validateUniqueHashSlice(sentinel error, field string, ss []string, max int) error {
	if len(ss) > max {
		res, err := nexw5.TryValidateUniqueHashSlice(nil, int64(len(ss)), int64(max))
		if err != nil {
			return newBoundValidationError(sentinel, field, int64(len(ss)), int64(max), "exceeds max entry count", fmt.Sprintf("keep %s <= %d entries", field, max))
		}
		return mapHashSliceResult(sentinel, field, ss, 0, res)
	}
	if len(ss) <= 256 {
		res, err := nexw5.TryValidateUniqueHashSlice(toNexw5HashSliceEntries(ss), int64(len(ss)), int64(max))
		if err != nil {
			return newValidationError(sentinel, field, "invalid hash slice", "use valid Public.ID() 64-char lowercase hex digests")
		}
		return mapHashSliceResult(sentinel, field, ss, 0, res)
	}
	seen := make(map[string]bool, len(ss))
	for start := 0; start < len(ss); start += 256 {
		chunk := ss[start:min(start+256, len(ss))]
		res, err := nexw5.TryValidateUniqueHashSlice(toNexw5HashSliceEntries(chunk), int64(len(chunk)), 256)
		if err != nil {
			return newValidationError(sentinel, field, "invalid hash slice", "use valid Public.ID() 64-char lowercase hex digests")
		}
		if err := mapHashSliceResult(sentinel, field, ss, start, res); err != nil {
			return err
		}
		for i, s := range chunk {
			if seen[s] {
				return newValidationError(sentinel, fmt.Sprintf("%s[%d]", field, start+i), fmt.Sprintf("duplicate actor id %s", s), "deduplicate actor IDs")
			}
			seen[s] = true
		}
	}
	return nil
}
