package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

// Explicit V3 wire profile, generation, schema, and storage identifiers.
// Protocol generation (3) is independent of Go module version, Fari 4 ABI,
// task attempt generation, storage layout, and HE provider identity.
const (
	WireGenerationV3 = 3
	WireProfileV3    = "nexum/v3"
	WireSchemaV3     = "nexum.wire/v3"
	StoreSchemaV3    = "nexum.store/v3"

	// IEEE-754 float64 exact integer range: [-(2^53-1), +(2^53-1)].
	// Strict V3 wire decoding rejects integers outside this range so JSON
	// intermediaries (JavaScript, Python, MCP maps) never silently corrupt values.
	MaxSafeJSONInt  int64  = (1 << 53) - 1
	MinSafeJSONInt  int64  = -MaxSafeJSONInt
	MaxSafeJSONUint uint64 = (1 << 53) - 1

	// Structural bounds enforced prior to allocation or recursion.
	MaxWireNestingDepth = 64
	MaxWireObjectFields = 4096

	// Per-kind byte size bounds enforced prior to JSON tokenization.
	MaxWireMarkerBytes  = 8 << 10 // 8 KiB
	MaxWireSmallBytes   = 64 << 10
	MaxWireSpecBytes    = 1 << 20 // 1 MiB
	MaxWireAttestBytes  = 2 << 20 // 2 MiB
	MaxWireBallotBytes  = 4 << 20 // 4 MiB
	MaxWirePartialBytes = 4 << 20 // 4 MiB
	MaxWireBundleBytes  = 8 << 20 // 8 MiB
)

// WireKind identifies the explicit signed object kind carried on the V3 wire.
type WireKind string

const (
	WireKindProtocolSpecV3         WireKind = "protocol_spec_v3"
	WireKindProtocolTranscriptV3   WireKind = "protocol_transcript_v3"
	WireKindTaskClaimV3            WireKind = "task_claim_v3"
	WireKindTaskTerminalBindingV3  WireKind = "task_terminal_binding_v3"
	WireKindTaskHandoffV3          WireKind = "task_handoff_v3"
	WireKindProtocolV3Bundle       WireKind = "protocol_v3_bundle"
	WireKindAccordPublicV3         WireKind = "accord_public_v3"
	WireKindPublicProposalV3       WireKind = "public_proposal_v3"
	WireKindPublicAttestV3         WireKind = "public_attest_v3"
	WireKindPublicFreezeV3         WireKind = "public_freeze_v3"
	WireKindPublicBallotV3         WireKind = "public_ballot_v3"
	WireKindPublicVetoV3           WireKind = "public_veto_v3"
	WireKindPublicOutcomeV3        WireKind = "public_outcome_v3"
	WireKindAccordTwoPhaseSealedV3 WireKind = "accord_two_phase_sealed_v3"
	WireKindAccordThresholdV3      WireKind = "accord_threshold_v3"
	WireKindThresholdPartialV3     WireKind = "threshold_partial_v3"
	WireKindAccordPromotionV3      WireKind = "accord_promotion_v3"
	WireKindStoreProfileMarker     WireKind = "store_profile_marker_v3"
	WireKindReviewSubject          WireKind = "review_subject_v3"
	WireKindAssignmentTransition   WireKind = "assignment_transition_v3"
	WireKindReviewSlotVerdict      WireKind = "review_slot_verdict_v3"
	WireKindReviewSlotSettlement   WireKind = "review_slot_settlement_v3"
)

// WireStoreKind identifies the namespace type guarded by StoreProfileMarker.
type WireStoreKind string

const (
	WireStoreKindProtocolV3 WireStoreKind = "protocol_v3"
	WireStoreKindAccordV3   WireStoreKind = "accord_v3"
)

// Strict wire decoding & storage profile errors.
var (
	ErrWireDecode                = errors.New("nex: strict v3 wire decode failed")
	ErrWirePayloadTooLarge       = errors.New("nex: wire payload exceeds maximum byte limit")
	ErrWireInvalidUTF8           = errors.New("nex: wire payload contains invalid UTF-8, NUL, control byte, or unpaired surrogate")
	ErrWireDuplicateKey          = errors.New("nex: wire JSON contains duplicate object key")
	ErrWireUnknownField          = errors.New("nex: wire JSON contains unknown or case-mismatched field")
	ErrWireTrailingData          = errors.New("nex: wire JSON contains trailing bytes")
	ErrWireUnsafeNumber          = errors.New("nex: wire JSON number exceeds 2^53-1 safe integer precision or is non-canonical")
	ErrWireDepthExceeded         = errors.New("nex: wire JSON exceeds maximum nesting depth or field count")
	ErrWireNullValue             = errors.New("nex: wire JSON contains disallowed null value")
	ErrWireUnsupportedGeneration = errors.New("nex: unsupported wire protocol generation")
	ErrWireUnsupportedSchema     = errors.New("nex: unsupported wire schema identifier")
	ErrWireKindMismatch          = errors.New("nex: wire object kind mismatch or invalid tagged body")
	ErrStoreProfileMissing       = errors.New("nex: non-empty store is missing required v3 profile marker")
	ErrStoreProfileMismatch      = errors.New("nex: store profile marker does not match current v3 profile")
)

// StoreProfileMarker marks an encrypted V3 store namespace with its storage
// schema, protocol generation, wire profile, and store kind. It is used solely
// for fail-closed compatibility rejection and diagnosis—never for selecting a
// historical reader.
type StoreProfileMarker struct {
	WireGeneration     int           `json:"wire_generation"`
	WireSchema         string        `json:"wire_schema"`
	WireKind           WireKind      `json:"wire_kind"`
	StoreSchema        string        `json:"store_schema"`
	ProtocolGeneration int           `json:"protocol_generation"`
	WireProfile        string        `json:"wire_profile"`
	StoreKind          WireStoreKind `json:"store_kind"`
}

// NewStoreProfileMarker constructs the current V3 StoreProfileMarker for kind.
func NewStoreProfileMarker(kind WireStoreKind) StoreProfileMarker {
	return StoreProfileMarker{
		WireGeneration:     WireGenerationV3,
		WireSchema:         WireSchemaV3,
		WireKind:           WireKindStoreProfileMarker,
		StoreSchema:        StoreSchemaV3,
		ProtocolGeneration: WireGenerationV3,
		WireProfile:        WireProfileV3,
		StoreKind:          kind,
	}
}

// ValidateStoreProfileMarker enforces exact V3 storage marker compatibility.
func ValidateStoreProfileMarker(m StoreProfileMarker, expectedKind WireStoreKind) error {
	code, err := nexw5.TryValidateStoreProfileMarker(nexw5.StoreProfileMarkerReq{
		WireGeneration: int64(m.WireGeneration), WireSchemaMatches: m.WireSchema == WireSchemaV3, WireKindMatches: m.WireKind == WireKindStoreProfileMarker,
		StoreSchemaMatches: m.StoreSchema == StoreSchemaV3, ProtocolGeneration: int64(m.ProtocolGeneration),
		WireProfileMatches: m.WireProfile == WireProfileV3, StoreKindMatches: m.StoreKind == expectedKind,
	})
	if err != nil {
		return fmt.Errorf("%w: marker validation failed", ErrStoreProfileMismatch)
	}
	switch code {
	case 0:
		return nil
	case 1, 2, 3:
		return fmt.Errorf("%w: %w", ErrStoreProfileMismatch, ValidateWireHeaderV3(m.WireGeneration, m.WireSchema, m.WireKind, WireKindStoreProfileMarker))
	case 4:
		return fmt.Errorf("%w: store_schema=%q want %q", ErrStoreProfileMismatch, m.StoreSchema, StoreSchemaV3)
	case 5:
		return fmt.Errorf("%w: protocol_generation=%d want %d", ErrStoreProfileMismatch, m.ProtocolGeneration, WireGenerationV3)
	case 6:
		return fmt.Errorf("%w: wire_profile=%q want %q", ErrStoreProfileMismatch, m.WireProfile, WireProfileV3)
	default:
		return fmt.Errorf("%w: store_kind=%q want %q", ErrStoreProfileMismatch, m.StoreKind, expectedKind)
	}
}

// ValidateWireHeaderV3 enforces exact generation, schema, and kind identity.
// Never falls back to another generation or decoder.
func ValidateWireHeaderV3(generation int, schema string, kind, expectedKind WireKind) error {
	code, err := nexw5.TryValidateWireHeaderV3(int64(generation), schema == WireSchemaV3, kind == expectedKind)
	if err != nil {
		return ErrWireDecode
	}
	switch code {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("%w: got %d, want %d", ErrWireUnsupportedGeneration, generation, WireGenerationV3)
	case 2:
		return fmt.Errorf("%w: got %q, want %q", ErrWireUnsupportedSchema, schema, WireSchemaV3)
	default:
		return fmt.Errorf("%w: got %q, want %q", ErrWireKindMismatch, kind, expectedKind)
	}
}

// CanonicalJSONDigest returns the lowercase 64-hex SHA-256 of canonical bytes.
func CanonicalJSONDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// EncodeCanonicalJSON serializes v using Go's deterministic encoding/json
// profile after verifying numeric safety (no >2^53-1 integer loss, no NaN/Inf)
// and UTF-8 integrity, enforcing maxBytes on the encoded output.
func EncodeCanonicalJSON(v any, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("%w: invalid maxBytes %d", ErrWireDecode, maxBytes)
	}
	if v == nil {
		return nil, fmt.Errorf("%w: nil value", ErrWireNullValue)
	}
	if err := checkGoValueCanonicalSafety(reflect.ValueOf(v), 0); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWireDecode, err)
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("%w: encoded %d bytes > limit %d", ErrWirePayloadTooLarge, len(raw), maxBytes)
	}
	if !utf8.Valid(raw) {
		return nil, ErrWireInvalidUTF8
	}
	return raw, nil
}

func checkGoValueCanonicalSafety(rv reflect.Value, depth int) error {
	if depth > MaxWireNestingDepth {
		return ErrWireDepthExceeded
	}
	if !rv.IsValid() {
		return nil
	}
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		return checkGoValueCanonicalSafety(rv.Elem(), depth)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := rv.Int()
		if ok, err := nexw5.TryValidateWireSafeInt64(n); err != nil || !ok {
			return fmt.Errorf("%w: signed integer %d outside safe JSON precision range", ErrWireUnsafeNumber, n)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		u := rv.Uint()
		if ok, err := nexw5.TryValidateWireSafeUint64(u); err != nil || !ok {
			return fmt.Errorf("%w: unsigned integer %d exceeds safe JSON precision range", ErrWireUnsafeNumber, u)
		}
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		fCode, err := nexw5.TryValidateWireSafeFloat(math.IsNaN(f), math.IsInf(f, 0), math.Signbit(f) && f == 0)
		if err != nil || fCode == 1 {
			return fmt.Errorf("%w: non-finite float", ErrWireUnsafeNumber)
		}
		if fCode == 2 {
			return fmt.Errorf("%w: non-canonical negative zero", ErrWireUnsafeNumber)
		}
	case reflect.String:
		s := rv.String()
		if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return ErrWireInvalidUTF8
		}
	case reflect.Slice:
		if rv.IsNil() {
			return nil
		}
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			// []byte encodes as base64.
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := checkGoValueCanonicalSafety(rv.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := checkGoValueCanonicalSafety(rv.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		iter := rv.MapRange()
		for iter.Next() {
			if err := checkGoValueCanonicalSafety(iter.Key(), depth+1); err != nil {
				return err
			}
			if err := checkGoValueCanonicalSafety(iter.Value(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		rt := rv.Type()
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if sf.PkgPath != "" {
				continue
			}
			if sf.Tag.Get("json") == "-" {
				continue
			}
			if err := checkGoValueCanonicalSafety(rv.Field(i), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// DecodeStrictJSON enforces the full Nexum V3 wire contract on raw before and
// during unmarshaling into dst (which MUST be a non-nil pointer to a struct or
// supported value):
//   - Size bound enforced BEFORE tokenization (ErrWirePayloadTooLarge)
//   - Valid UTF-8, no BOM, no raw control chars, no \u0000, no unpaired UTF-16 surrogates
//   - Duplicate key rejection at every nesting level (including Unicode-escaped duplicates)
//   - Exact case-sensitive field matching and unknown-field rejection
//   - Safe JSON integer precision within [-(2^53-1), +(2^53-1)] and strict int-vs-float typing
//   - Null rejection for root and non-pointer structs
//   - Zero trailing non-whitespace bytes after the single JSON value
func DecodeStrictJSON(raw []byte, maxBytes int, dst any) error {
	if dst == nil {
		return fmt.Errorf("%w: nil destination", ErrWireDecode)
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("%w: destination must be a non-nil pointer", ErrWireDecode)
	}
	if maxBytes <= 0 {
		return fmt.Errorf("%w: invalid maxBytes %d", ErrWireDecode, maxBytes)
	}
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty payload", ErrWireDecode)
	}
	if len(raw) > maxBytes {
		return fmt.Errorf("%w: payload %d bytes > limit %d", ErrWirePayloadTooLarge, len(raw), maxBytes)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return fmt.Errorf("%w: UTF-8 BOM not permitted", ErrWireInvalidUTF8)
	}
	if !utf8.Valid(raw) {
		return ErrWireInvalidUTF8
	}

	sc := strictJSONScanner{data: raw}
	if err := sc.validateAgainstType(rv.Elem().Type()); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return fmt.Errorf("%w: %v", ErrWireUnknownField, err)
		}
		return fmt.Errorf("%w: %v", ErrWireDecode, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ErrWireTrailingData
	}
	return nil
}

type strictJSONScanner struct {
	data []byte
	pos  int
}

func (s *strictJSONScanner) skipWS() {
	for s.pos < len(s.data) {
		switch s.data[s.pos] {
		case ' ', '\t', '\r', '\n':
			s.pos++
		default:
			return
		}
	}
}

func (s *strictJSONScanner) validateAgainstType(target reflect.Type) error {
	s.skipWS()
	if s.pos >= len(s.data) {
		return fmt.Errorf("%w: empty JSON input", ErrWireDecode)
	}
	if s.data[s.pos] == 'n' {
		return fmt.Errorf("%w: root value cannot be null", ErrWireNullValue)
	}
	if err := s.scanValue(target, 0); err != nil {
		return err
	}
	s.skipWS()
	if s.pos != len(s.data) {
		return fmt.Errorf("%w: unexpected byte at offset %d", ErrWireTrailingData, s.pos)
	}
	return nil
}

func (s *strictJSONScanner) scanValue(target reflect.Type, depth int) error {
	if depth > MaxWireNestingDepth {
		return ErrWireDepthExceeded
	}
	s.skipWS()
	if s.pos >= len(s.data) {
		return fmt.Errorf("%w: unexpected EOF", ErrWireDecode)
	}
	// Unwrap pointers for type checking; track pointer nullability.
	isPtr := false
	elemType := target
	for elemType != nil && elemType.Kind() == reflect.Pointer {
		isPtr = true
		elemType = elemType.Elem()
	}

	switch s.data[s.pos] {
	case '{':
		return s.scanObject(elemType, depth)
	case '[':
		return s.scanArray(elemType, depth)
	case '"':
		_, err := s.scanString()
		return err
	case 't':
		return s.expectLiteral("true")
	case 'f':
		return s.expectLiteral("false")
	case 'n':
		if err := s.expectLiteral("null"); err != nil {
			return err
		}
		if elemType != nil && !isPtr {
			switch elemType.Kind() {
			case reflect.Slice, reflect.Map, reflect.Interface:
				// Explicit null for optional slice/map/interface allowed only if non-root (handled at root).
			default:
				return fmt.Errorf("%w: null not permitted for %s", ErrWireNullValue, elemType.Kind())
			}
		}
		return nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return s.scanNumber(elemType)
	default:
		return fmt.Errorf("%w: unexpected token byte 0x%02x at offset %d", ErrWireDecode, s.data[s.pos], s.pos)
	}
}

func (s *strictJSONScanner) expectLiteral(lit string) error {
	if s.pos+len(lit) > len(s.data) || string(s.data[s.pos:s.pos+len(lit)]) != lit {
		return fmt.Errorf("%w: invalid literal at offset %d", ErrWireDecode, s.pos)
	}
	s.pos += len(lit)
	return nil
}

func (s *strictJSONScanner) scanObject(elemType reflect.Type, depth int) error {
	s.pos++ // '{'
	s.skipWS()

	var fieldMap map[string]reflect.Type
	var mapValType reflect.Type
	checkStructFields := false
	if elemType != nil {
		switch elemType.Kind() {
		case reflect.Struct:
			// Check if type implements custom json.Unmarshaler (e.g., time.Time, json.RawMessage)
			if !implementsJSONUnmarshaler(elemType) {
				fieldMap = structJSONFields(elemType)
				checkStructFields = true
			}
		case reflect.Map:
			mapValType = elemType.Elem()
		}
	}

	if s.pos < len(s.data) && s.data[s.pos] == '}' {
		s.pos++
		return nil
	}

	seen := make(map[string]struct{})
	count := 0
	for {
		s.skipWS()
		if s.pos >= len(s.data) || s.data[s.pos] != '"' {
			return fmt.Errorf("%w: expected object key at offset %d", ErrWireDecode, s.pos)
		}
		key, err := s.scanString()
		if err != nil {
			return err
		}
		count++
		if count > MaxWireObjectFields {
			return fmt.Errorf("%w: object key count exceeds %d", ErrWireDepthExceeded, MaxWireObjectFields)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: duplicate key %q", ErrWireDuplicateKey, key)
		}
		seen[key] = struct{}{}

		var valType reflect.Type
		if checkStructFields {
			ft, ok := fieldMap[key]
			if !ok {
				return fmt.Errorf("%w: unknown or case-mismatched field %q", ErrWireUnknownField, key)
			}
			valType = ft
		} else if mapValType != nil {
			valType = mapValType
		}

		s.skipWS()
		if s.pos >= len(s.data) || s.data[s.pos] != ':' {
			return fmt.Errorf("%w: expected ':' after key %q at offset %d", ErrWireDecode, key, s.pos)
		}
		s.pos++

		if err := s.scanValue(valType, depth+1); err != nil {
			return err
		}

		s.skipWS()
		if s.pos >= len(s.data) {
			return fmt.Errorf("%w: unterminated object", ErrWireDecode)
		}
		if s.data[s.pos] == '}' {
			s.pos++
			return nil
		}
		if s.data[s.pos] != ',' {
			return fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrWireDecode, s.pos)
		}
		s.pos++
	}
}

func (s *strictJSONScanner) scanArray(elemType reflect.Type, depth int) error {
	s.pos++ // '['
	s.skipWS()
	if s.pos < len(s.data) && s.data[s.pos] == ']' {
		s.pos++
		return nil
	}
	var itemType reflect.Type
	if elemType != nil && (elemType.Kind() == reflect.Slice || elemType.Kind() == reflect.Array) {
		itemType = elemType.Elem()
	}
	for {
		if err := s.scanValue(itemType, depth+1); err != nil {
			return err
		}
		s.skipWS()
		if s.pos >= len(s.data) {
			return fmt.Errorf("%w: unterminated array", ErrWireDecode)
		}
		if s.data[s.pos] == ']' {
			s.pos++
			return nil
		}
		if s.data[s.pos] != ',' {
			return fmt.Errorf("%w: expected ',' or ']' at offset %d", ErrWireDecode, s.pos)
		}
		s.pos++
	}
}

func (s *strictJSONScanner) scanString() (string, error) {
	s.pos++ // opening '"'
	var b strings.Builder
	for s.pos < len(s.data) {
		c := s.data[s.pos]
		if c == '"' {
			s.pos++
			return b.String(), nil
		}
		if c < 0x20 {
			return "", fmt.Errorf("%w: unescaped control byte 0x%02x at offset %d", ErrWireInvalidUTF8, c, s.pos)
		}
		if c == '\\' {
			s.pos++
			if s.pos >= len(s.data) {
				return "", fmt.Errorf("%w: truncated escape", ErrWireDecode)
			}
			esc := s.data[s.pos]
			s.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, err := s.scanHex4()
				if err != nil {
					return "", err
				}
				if r == 0 {
					return "", fmt.Errorf("%w: NUL escape \\u0000 is forbidden", ErrWireInvalidUTF8)
				}
				if r >= 0xDC00 && r <= 0xDFFF {
					return "", fmt.Errorf("%w: unpaired low UTF-16 surrogate \\u%04x", ErrWireInvalidUTF8, r)
				}
				if r >= 0xD800 && r <= 0xDBFF {
					// Must be immediately followed by \uXXXX low surrogate.
					if s.pos+6 > len(s.data) || s.data[s.pos] != '\\' || s.data[s.pos+1] != 'u' {
						return "", fmt.Errorf("%w: unpaired high UTF-16 surrogate \\u%04x", ErrWireInvalidUTF8, r)
					}
					s.pos += 2
					r2, err := s.scanHex4()
					if err != nil {
						return "", err
					}
					if r2 < 0xDC00 || r2 > 0xDFFF {
						return "", fmt.Errorf("%w: invalid surrogate pair \\u%04x\\u%04x", ErrWireInvalidUTF8, r, r2)
					}
					decoded := utf16.DecodeRune(r, r2)
					if decoded == utf8.RuneError {
						return "", ErrWireInvalidUTF8
					}
					b.WriteRune(decoded)
				} else {
					b.WriteRune(r)
				}
			default:
				return "", fmt.Errorf("%w: invalid escape \\%c", ErrWireDecode, esc)
			}
			continue
		}
		if c < 0x80 {
			b.WriteByte(c)
			s.pos++
			continue
		}
		r, sz := utf8.DecodeRune(s.data[s.pos:])
		if r == utf8.RuneError && sz == 1 {
			return "", ErrWireInvalidUTF8
		}
		b.WriteRune(r)
		s.pos += sz
	}
	return "", fmt.Errorf("%w: unterminated string", ErrWireDecode)
}

func (s *strictJSONScanner) scanHex4() (rune, error) {
	if s.pos+4 > len(s.data) {
		return 0, fmt.Errorf("%w: truncated \\uXXXX escape", ErrWireDecode)
	}
	var val rune
	for i := 0; i < 4; i++ {
		c := s.data[s.pos+i]
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			val |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			val |= rune(c-'A') + 10
		default:
			return 0, fmt.Errorf("%w: invalid hex digit %q in \\u escape", ErrWireDecode, c)
		}
	}
	s.pos += 4
	return val, nil
}

func (s *strictJSONScanner) scanNumber(elemType reflect.Type) error {
	start := s.pos
	negative := false
	if s.data[s.pos] == '-' {
		negative = true
		s.pos++
		if s.pos >= len(s.data) {
			return fmt.Errorf("%w: bare minus sign", ErrWireDecode)
		}
	}
	if s.data[s.pos] == '0' {
		s.pos++
		if s.pos < len(s.data) && s.data[s.pos] >= '0' && s.data[s.pos] <= '9' {
			return fmt.Errorf("%w: leading zero in number", ErrWireUnsafeNumber)
		}
	} else if s.data[s.pos] >= '1' && s.data[s.pos] <= '9' {
		s.pos++
		for s.pos < len(s.data) && s.data[s.pos] >= '0' && s.data[s.pos] <= '9' {
			s.pos++
		}
	} else {
		return fmt.Errorf("%w: invalid number at offset %d", ErrWireDecode, start)
	}

	hasFrac := false
	if s.pos < len(s.data) && s.data[s.pos] == '.' {
		hasFrac = true
		s.pos++
		if s.pos >= len(s.data) || s.data[s.pos] < '0' || s.data[s.pos] > '9' {
			return fmt.Errorf("%w: invalid fraction in number", ErrWireDecode)
		}
		for s.pos < len(s.data) && s.data[s.pos] >= '0' && s.data[s.pos] <= '9' {
			s.pos++
		}
	}

	hasExp := false
	if s.pos < len(s.data) && (s.data[s.pos] == 'e' || s.data[s.pos] == 'E') {
		hasExp = true
		s.pos++
		if s.pos < len(s.data) && (s.data[s.pos] == '+' || s.data[s.pos] == '-') {
			s.pos++
		}
		if s.pos >= len(s.data) || s.data[s.pos] < '0' || s.data[s.pos] > '9' {
			return fmt.Errorf("%w: invalid exponent in number", ErrWireDecode)
		}
		for s.pos < len(s.data) && s.data[s.pos] >= '0' && s.data[s.pos] <= '9' {
			s.pos++
		}
	}

	tok := string(s.data[start:s.pos])
	isFloatTarget := elemType != nil && (elemType.Kind() == reflect.Float32 || elemType.Kind() == reflect.Float64)
	isIntTarget := elemType != nil && (elemType.Kind() >= reflect.Int && elemType.Kind() <= reflect.Uintptr)

	if hasFrac || hasExp {
		if isIntTarget {
			return fmt.Errorf("%w: non-integer JSON number %q for integer field", ErrWireUnsafeNumber, tok)
		}
		f, err := strconv.ParseFloat(tok, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("%w: invalid or non-finite float %q", ErrWireUnsafeNumber, tok)
		}
		if negative && f == 0 {
			return fmt.Errorf("%w: negative zero %q is not canonical", ErrWireUnsafeNumber, tok)
		}
		if math.Abs(f) > float64(MaxSafeJSONInt) {
			return fmt.Errorf("%w: float %q exceeds safe magnitude bound", ErrWireUnsafeNumber, tok)
		}
		return nil
	}

	// Pure integer token.
	if negative && tok == "-0" {
		return fmt.Errorf("%w: negative zero -0 is not canonical", ErrWireUnsafeNumber)
	}
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil || n > MaxSafeJSONInt || n < MinSafeJSONInt {
		return fmt.Errorf("%w: integer %q outside exact IEEE-754 safe range [-(2^53-1), 2^53-1]", ErrWireUnsafeNumber, tok)
	}
	if !isFloatTarget && isIntTarget {
		switch elemType.Kind() {
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			if n < 0 {
				return fmt.Errorf("%w: negative integer %d for unsigned field", ErrWireUnsafeNumber, n)
			}
		}
	}
	return nil
}

var jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

func implementsJSONUnmarshaler(t reflect.Type) bool {
	if t == nil {
		return false
	}
	if t.Implements(jsonUnmarshalerType) {
		return true
	}
	return reflect.PointerTo(t).Implements(jsonUnmarshalerType)
}

func structJSONFields(t reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type)
	collectStructJSONFields(t, out)
	return out
}

func collectStructJSONFields(t reflect.Type, out map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.PkgPath != "" && !sf.Anonymous {
			continue
		}
		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" && sf.Anonymous {
			ft := sf.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectStructJSONFields(ft, out)
				continue
			}
		}
		if name == "" {
			name = sf.Name
		}
		out[name] = sf.Type
	}
}

// --- Per-Kind Strict Decoders & Canonical Encoders for Existing V3 Wire Objects ---

// EncodeStoreProfileMarkerCanonical encodes m in canonical V3 JSON.
func EncodeStoreProfileMarkerCanonical(m StoreProfileMarker) ([]byte, error) {
	if err := ValidateStoreProfileMarker(m, m.StoreKind); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(m, MaxWireMarkerBytes)
}

// DecodeStoreProfileMarkerStrict strictly decodes and validates a StoreProfileMarker.
func DecodeStoreProfileMarkerStrict(raw []byte, expectedKind WireStoreKind) (StoreProfileMarker, error) {
	var m StoreProfileMarker
	if err := DecodeStrictJSON(raw, MaxWireMarkerBytes, &m); err != nil {
		return StoreProfileMarker{}, err
	}
	if err := ValidateStoreProfileMarker(m, expectedKind); err != nil {
		return StoreProfileMarker{}, err
	}
	return m, nil
}

// EncodeProtocolSpecV3Canonical encodes a validated ProtocolVersionV3 spec.
func EncodeProtocolSpecV3Canonical(spec ProtocolSpecV3) ([]byte, error) {
	if spec.Version != ProtocolVersionV3 {
		return nil, fmt.Errorf("%w: protocol_spec_v3 version=%d want %d", ErrWireUnsupportedGeneration, spec.Version, ProtocolVersionV3)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(spec, MaxWireSpecBytes)
}

// DecodeProtocolSpecV3Strict strictly decodes a ProtocolSpecV3 requiring Version == 3.
func DecodeProtocolSpecV3Strict(raw []byte) (ProtocolSpecV3, error) {
	var spec ProtocolSpecV3
	if err := DecodeStrictJSON(raw, MaxWireSpecBytes, &spec); err != nil {
		return ProtocolSpecV3{}, err
	}
	if spec.Version != ProtocolVersionV3 {
		return ProtocolSpecV3{}, fmt.Errorf("%w: protocol_spec_v3 version=%d want %d", ErrWireUnsupportedGeneration, spec.Version, ProtocolVersionV3)
	}
	if err := spec.Validate(); err != nil {
		return ProtocolSpecV3{}, err
	}
	return spec, nil
}

// EncodeProtocolV3TranscriptCanonical encodes a ProtocolV3Transcript canonically.
func EncodeProtocolV3TranscriptCanonical(tr ProtocolV3Transcript) ([]byte, error) {
	return EncodeCanonicalJSON(tr, MaxWireBundleBytes)
}

// DecodeProtocolV3TranscriptStrict strictly decodes a ProtocolV3Transcript.
func DecodeProtocolV3TranscriptStrict(raw []byte) (ProtocolV3Transcript, error) {
	var tr ProtocolV3Transcript
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &tr); err != nil {
		return ProtocolV3Transcript{}, err
	}
	if !validAccordID(tr.ProtocolID) {
		return ProtocolV3Transcript{}, ErrProtocolV3Transcript
	}
	return tr, nil
}

// EncodeTwoPhaseThresholdPartialCanonical encodes a threshold partial decryption canonically.
func EncodeTwoPhaseThresholdPartialCanonical(p TwoPhaseThresholdPartialDecryption) ([]byte, error) {
	return EncodeCanonicalJSON(p, MaxWirePartialBytes)
}

// DecodeTwoPhaseThresholdPartialStrict strictly decodes a threshold partial
// decryption directly from bounded raw JSON bytes (before any map[string]any
// conversion or alias normalization). Intended for byte-preserving MCP/RPC ingress.
func DecodeTwoPhaseThresholdPartialStrict(raw []byte) (TwoPhaseThresholdPartialDecryption, error) {
	var p TwoPhaseThresholdPartialDecryption
	if err := DecodeStrictJSON(raw, MaxWirePartialBytes, &p); err != nil {
		return TwoPhaseThresholdPartialDecryption{}, err
	}
	if !validAccordID(p.AccordID) || !protocolHash(p.SpecDigest) || !protocolHash(p.FreezeCommitmentDigest) || !protocolHash(p.AggregateDigest) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseTally
	}
	return p, nil
}

// EncodeTwoPhaseSealedAccordBundleCanonical encodes a TwoPhaseSealedAccordBundle canonically.
func EncodeTwoPhaseSealedAccordBundleCanonical(b TwoPhaseSealedAccordBundle) ([]byte, error) {
	return EncodeCanonicalJSON(b, MaxWireBundleBytes)
}

// DecodeTwoPhaseSealedAccordBundleStrict strictly decodes a TwoPhaseSealedAccordBundle.
func DecodeTwoPhaseSealedAccordBundleStrict(raw []byte) (TwoPhaseSealedAccordBundle, error) {
	var b TwoPhaseSealedAccordBundle
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &b); err != nil {
		return TwoPhaseSealedAccordBundle{}, err
	}
	return b, nil
}

// EncodeTwoPhaseThresholdAccordBundleCanonical encodes a TwoPhaseThresholdAccordBundle canonically.
func EncodeTwoPhaseThresholdAccordBundleCanonical(b TwoPhaseThresholdAccordBundle) ([]byte, error) {
	return EncodeCanonicalJSON(b, MaxWireBundleBytes)
}

// DecodeTwoPhaseThresholdAccordBundleStrict strictly decodes a TwoPhaseThresholdAccordBundle.
func DecodeTwoPhaseThresholdAccordBundleStrict(raw []byte) (TwoPhaseThresholdAccordBundle, error) {
	var b TwoPhaseThresholdAccordBundle
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &b); err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}
	return b, nil
}
