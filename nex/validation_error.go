package nex

import (
	"fmt"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"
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

func validateAccordIDField(sentinel error, field, value, hint string) error {
	if validAccordID(value) {
		return nil
	}
	if !utf8.ValidString(value) {
		return newValidationError(sentinel, field, "must be valid UTF-8", hint)
	}
	if len(value) == 0 {
		return newValidationError(sentinel, field, "must not be empty", hint)
	}
	if len(value) > MaxProtocolV3ModelFamilyBytes {
		return newBoundValidationError(sentinel, field, int64(len(value)), MaxProtocolV3ModelFamilyBytes, "exceeds max identifier byte length", hint)
	}
	for _, r := range value {
		if r == 0 || unicode.IsControl(r) {
			return newValidationError(sentinel, field, "must not contain NUL or control characters", hint)
		}
		if unicode.IsSpace(r) {
			return newValidationError(sentinel, field, "must not contain whitespace", hint)
		}
	}
	return newValidationError(sentinel, field, "invalid identifier", hint)
}

func validateAccordTextField(sentinel error, field, value, hint string) error {
	if validAccordText(value) {
		return nil
	}
	if !validUTF8NoControl(value) {
		return newValidationError(sentinel, field, "must be valid UTF-8 without NUL or control characters", hint)
	}
	if len(value) == 0 {
		return newValidationError(sentinel, field, "must not be empty", hint)
	}
	if len(value) > maxProtocolV3TextBytes {
		return newBoundValidationError(sentinel, field, int64(len(value)), maxProtocolV3TextBytes, "exceeds max byte length", hint)
	}
	if strings.TrimSpace(value) != value {
		return newValidationError(sentinel, field, "must not have leading or trailing whitespace", hint)
	}
	return newValidationError(sentinel, field, "invalid text", hint)
}

func validateUTF8TextField(sentinel error, field, value string, allowEmpty bool, maxBytes int, emptyHint, overLimitHint string) error {
	if !validUTF8NoNUL(value) {
		return newValidationError(sentinel, field, "must be valid UTF-8 without NUL bytes", "remove invalid UTF-8 or NUL bytes")
	}
	if !allowEmpty && len(value) == 0 {
		return newValidationError(sentinel, field, "must not be empty", emptyHint)
	}
	if len(value) > maxBytes {
		return newBoundValidationError(sentinel, field, int64(len(value)), int64(maxBytes), "exceeds max byte length", overLimitHint)
	}
	return nil
}

func validateModelFamilyField(sentinel error, field, value string) error {
	if !validUTF8NoControl(value) {
		return newValidationError(sentinel, field, "must be valid UTF-8 without NUL or control characters", "remove invalid UTF-8, NUL, or control characters from model_family")
	}
	if len(value) > MaxProtocolV3ModelFamilyBytes {
		return newBoundValidationError(sentinel, field, int64(len(value)), MaxProtocolV3ModelFamilyBytes, "exceeds max byte length", "keep model_family <= 128 bytes")
	}
	return nil
}

func validateProtocolHashField(sentinel error, field, value, hint string) error {
	if protocolHash(value) {
		return nil
	}
	if len(value) == 0 {
		return newValidationError(sentinel, field, "must not be empty (expected 64-char lowercase hex SHA-256 digest)", hint)
	}
	return newValidationError(sentinel, field, "must be a 64-char lowercase hex SHA-256 digest", hint)
}

func validateScoreField(sentinel error, field string, score float64) error {
	if math.IsNaN(score) || math.IsInf(score, 0) || score < 0.0 || score > 1.0 {
		return newValidationError(sentinel, field, fmt.Sprintf("must be finite in [0.0, 1.0], got %v", score), "set score between 0.0 and 1.0")
	}
	return nil
}

func validatePositiveTimestamp(sentinel error, field string, ts int64) error {
	if ts <= 0 {
		return newBoundValidationError(sentinel, field, ts, 1, fmt.Sprintf("must be > 0, got %d", ts), "provide a positive timestamp")
	}
	return nil
}

func validateUniqueHashSlice(sentinel error, field string, ss []string, max int) error {
	if len(ss) > max {
		return newBoundValidationError(sentinel, field, int64(len(ss)), int64(max), "exceeds max entry count", fmt.Sprintf("keep %s <= %d entries", field, max))
	}
	seen := make(map[string]bool, len(ss))
	for i, s := range ss {
		elemField := fmt.Sprintf("%s[%d]", field, i)
		if err := validateProtocolHashField(sentinel, elemField, s, "use valid Public.ID() 64-char lowercase hex digests"); err != nil {
			return err
		}
		if seen[s] {
			return newValidationError(sentinel, elemField, fmt.Sprintf("duplicate actor id %s", s), "deduplicate actor IDs")
		}
		seen[s] = true
	}
	return nil
}
