// Package release implements offline release test collection, reproducible
// build comparison via Speculum, and Vestigium claim-graph verification.
// Pure claim-verdict and build-comparison policies are authored in policy.fari
// and compiled to policy_fari_gen.go via faric.
package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	ReportSchema      = "agent-report/v1"
	GraphSchema       = "vestigium/v1"
	MaxSHABytes       = 1024
	MaxJSONBytes      = 10 * 1024 * 1024
	MaxJSONDepth      = 32
	SubprocessTimeout = 30 * time.Second

	NexumClaimID      = "source-nexum"
	ConclusionClaimID = "release-conclusion"
)

var (
	gitSHARe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

	SourceProjects = []string{"nexum", "comlink", "nectere"}
	ReportProjects = []string{"speculum", "nexum", "comlink", "nectere", "fabrica"}
	EnvelopeKeys   = map[string]struct{}{
		"schema":  {},
		"project": {},
		"status":  {},
		"summary": {},
		"result":  {},
	}

	ExpectedDirectAffectedIDs = []string{
		"build-proof-speculum",
		"test-comlink",
		"test-nectere",
		"test-nexum",
	}
	ExpectedAffectedIDs = []string{
		"build-proof-speculum",
		"release-conclusion",
		"test-comlink",
		"test-nectere",
		"test-nexum",
	}
	ExpectedUnaffectedIDs = []string{
		"capacity-fabrica",
		"source-comlink",
		"source-nectere",
	}
	ExpectedConclusionAncestors = []string{
		"build-proof-speculum",
		"source-comlink",
		"source-nectere",
		"source-nexum",
		"test-comlink",
		"test-nectere",
		"test-nexum",
	}
)

// GateError is returned when any evidence check, CLI invocation, or graph invariant fails.
type GateError struct {
	Msg string
}

func (e *GateError) Error() string {
	return e.Msg
}

func gateErrorf(format string, args ...any) error {
	return &GateError{Msg: fmt.Sprintf(format, args...)}
}

// ClaimSpec describes one claim in the release evidence graph.
type ClaimSpec struct {
	ClaimID        string
	Statement      string
	EvidenceSHA256 string
	Author         string
	Dependencies   []string
	Confidence     float64
}

// EvidenceBundle holds validated source pins, file digests, and claim specs.
type EvidenceBundle struct {
	SourceSHAs  map[string]string
	FileDigests map[string]string
	Claims      []ClaimSpec
}

// SHA256Bytes returns the lowercase hex SHA-256 digest of data.
func SHA256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// FormatRFC3339UTC formats t in UTC without fractional seconds.
func FormatRFC3339UTC(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}

// ReadRegularFile reads a non-symlink regular file bounded by maxBytes.
func ReadRegularFile(path string, maxBytes int64, label string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, gateErrorf("%s: missing or unreadable", label)
	}
	if !info.Mode().IsRegular() {
		return nil, gateErrorf("%s: must be a regular file", label)
	}
	if info.Size() > maxBytes {
		return nil, gateErrorf("%s: exceeds maximum size of %d bytes", label, maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, gateErrorf("%s: failed to read file", label)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, gateErrorf("%s: failed to read file", label)
	}
	if int64(len(data)) > maxBytes {
		return nil, gateErrorf("%s: exceeds maximum size of %d bytes", label, maxBytes)
	}
	return data, nil
}

// LoadGitSHAFile validates <evidenceDir>/<project>.sha and returns (lowercaseSHA, fileSHA256).
func LoadGitSHAFile(evidenceDir, project string) (string, string, error) {
	filename := project + ".sha"
	raw, err := ReadRegularFile(filepath.Join(evidenceDir, filename), MaxSHABytes, filename)
	if err != nil {
		return "", "", err
	}
	if !utf8.Valid(raw) {
		return "", "", gateErrorf("%s: invalid UTF-8", filename)
	}
	text := string(raw)
	if strings.ContainsRune(text, '\x00') {
		return "", "", gateErrorf("%s: contains NUL byte", filename)
	}
	trimmed := text
	if strings.HasSuffix(trimmed, "\r\n") {
		trimmed = trimmed[:len(trimmed)-2]
	} else if strings.HasSuffix(trimmed, "\n") {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if !gitSHARe.MatchString(trimmed) {
		return "", "", gateErrorf("%s: must contain one 40-char hex git SHA", filename)
	}
	return strings.ToLower(trimmed), SHA256Bytes(raw), nil
}

// checkUnpairedSurrogates rejects JSON strings containing unpaired UTF-16 surrogate escapes.
func checkUnpairedSurrogates(raw []byte, label string) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if !inString {
			if b == '"' {
				inString = true
			}
			continue
		}
		if b == '"' {
			inString = false
			continue
		}
		if b != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return gateErrorf("%s: invalid JSON (unterminated escape)", label)
		}
		next := raw[i+1]
		if next != 'u' {
			i++
			continue
		}
		if i+6 > len(raw) {
			return gateErrorf("%s: invalid JSON (short unicode escape)", label)
		}
		code, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		if err != nil {
			return gateErrorf("%s: invalid JSON (bad unicode escape)", label)
		}
		i += 5
		if code >= 0xD800 && code <= 0xDBFF {
			// High surrogate must be followed immediately by a low surrogate \uDC00..\uDFFF.
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return gateErrorf("%s: contains unpaired UTF-16 surrogate", label)
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return gateErrorf("%s: contains unpaired UTF-16 surrogate", label)
			}
			i += 6
		} else if code >= 0xDC00 && code <= 0xDFFF {
			return gateErrorf("%s: contains unpaired UTF-16 surrogate", label)
		}
	}
	return nil
}

func decodeStrictValue(dec *json.Decoder, tok json.Token, depth int, label string) (any, error) {
	if depth > MaxJSONDepth {
		return nil, gateErrorf("%s: JSON nesting exceeds maximum depth %d", label, MaxJSONDepth)
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, gateErrorf("%s: invalid JSON (%v)", label, err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, gateErrorf("%s: invalid JSON (non-string key)", label)
				}
				if _, dup := obj[key]; dup {
					return nil, gateErrorf("duplicate JSON object key %q", key)
				}
				valTok, err := dec.Token()
				if err != nil {
					return nil, gateErrorf("%s: invalid JSON (%v)", label, err)
				}
				val, err := decodeStrictValue(dec, valTok, depth+1, label)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, gateErrorf("%s: invalid JSON (unclosed object)", label)
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				itemTok, err := dec.Token()
				if err != nil {
					return nil, gateErrorf("%s: invalid JSON (%v)", label, err)
				}
				item, err := decodeStrictValue(dec, itemTok, depth+1, label)
				if err != nil {
					return nil, err
				}
				arr = append(arr, item)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, gateErrorf("%s: invalid JSON (unclosed array)", label)
			}
			return arr, nil
		default:
			return nil, gateErrorf("%s: invalid JSON (unexpected delimiter %v)", label, v)
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(v), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, gateErrorf("%s: non-finite number", label)
		}
		return v, nil
	case string, bool, nil:
		return v, nil
	default:
		return nil, gateErrorf("%s: invalid JSON token", label)
	}
}

// ParseStrictJSONObject parses a strict RFC 8259 JSON object rejecting invalid UTF-8,
// unpaired UTF-16 surrogates, duplicate keys, non-standard constants, excessive depth,
// and trailing data. Numbers are preserved as json.Number for exact integer checking.
func ParseStrictJSONObject(raw []byte, label string) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, gateErrorf("%s: invalid UTF-8", label)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, gateErrorf("%s: JSON file is empty", label)
	}
	if err := checkUnpairedSurrogates(raw, label); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, gateErrorf("%s: invalid JSON (%v)", label, err)
	}
	val, err := decodeStrictValue(dec, tok, 1, label)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, gateErrorf("%s: invalid JSON (trailing data)", label)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, gateErrorf("%s: top-level JSON value must be an object", label)
	}
	return obj, nil
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := string(n)
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		i, err := strconv.ParseInt(s, 10, 64)
		return i, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

func eqInt(v any, expected int64) bool {
	i, ok := asInt64(v)
	return ok && i == expected
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func asSlice(v any) ([]any, bool) {
	s, ok := v.([]any)
	return s, ok
}

// CheckResults validates project-specific result payloads against pins using Fari policies.
func CheckResults(project string, result map[string]any, pins map[string]string) error {
	if slices.Contains(SourceProjects, project) {
		srcRev, _ := asString(result["source_revision"])
		nexRev, _ := asString(result["nexum_revision"])
		testedCnt, testedOK := asInt64(result["tested_packages"])
		var testedUint uint64
		if testedOK && testedCnt > 0 {
			testedUint = uint64(testedCnt)
		}
		raceVal, raceOK := asBool(result["race"])
		testDigest, digestStrOK := asString(result["test_log_sha256"])

		adapterTests, adapterTestsOK := asInt64(result["adapter_tests"])
		var adapterTestsUint uint64
		if adapterTestsOK && adapterTests > 0 {
			adapterTestsUint = uint64(adapterTests)
		}

		in := DefaultCheckSourceReportInput()
		in.Project = project
		in.SourceRevMatch = srcRev == pins[project]
		in.NexumRevMatch = nexRev == pins["nexum"]
		in.VetOk = eqInt(result["vet_exit"], 0)
		in.TestOk = eqInt(result["test_exit"], 0)
		in.TestedPackages = testedUint
		in.RaceEnabled = raceOK && raceVal
		in.TestDigestValid = digestStrOK && sha256Re.MatchString(testDigest)
		adapterDigest, _ := asString(result["adapter_log_sha256"])
		in.AdapterOk = eqInt(result["adapter_exit"], 0) && sha256Re.MatchString(adapterDigest)
		in.AdapterTests = adapterTestsUint
		handoffDigest, _ := asString(result["handoff_log_sha256"])
		in.HandoffOk = eqInt(result["handoff_exit"], 0) && sha256Re.MatchString(handoffDigest)

		ruling, err := CheckSourceReport(in)
		if err != nil {
			return gateErrorf("%s: policy error: %v", project, err)
		}
		if ruling.Ruling != "grant" {
			return gateErrorf("%s: %s", project, ruling.Reason)
		}
		return nil
	}

	if project == "fabrica" {
		metrics, hasMetrics := asMap(result["metrics"])
		overcommit := true
		var grantedUint, eventsUint uint64
		if hasMetrics {
			if oc, ok := asBool(metrics["overcommit_detected"]); ok {
				overcommit = oc
			}
			if g, ok := asInt64(metrics["granted"]); ok && g >= 0 {
				grantedUint = uint64(g)
			}
			if ev, ok := asInt64(metrics["events_processed"]); ok && ev >= 0 {
				eventsUint = uint64(ev)
			}
		}
		in := DefaultCheckFabricaReportInput()
		in.HasMetrics = hasMetrics
		in.OvercommitDetected = overcommit
		in.Granted = grantedUint
		in.EventsProcessed = eventsUint
		ruling, err := CheckFabricaReport(in)
		if err != nil {
			return gateErrorf("fabrica: policy error: %v", err)
		}
		if ruling.Ruling != "grant" {
			return gateErrorf("%s", ruling.Reason)
		}
		return nil
	}

	// Speculum report
	topVerdict, _ := asString(result["verdict"])
	builds, hasBuilds := asMap(result["binaries"])
	topReproduced := topVerdict == "reproduced" && hasBuilds

	pairs := [][2]string{
		{"nex", "nexum"},
		{"comlink", "comlink"},
		{"dag-ctl", "nectere"},
	}
	for _, pair := range pairs {
		binary, repo := pair[0], pair[1]
		var build map[string]any
		var hasBuild bool
		if hasBuilds {
			build, hasBuild = asMap(builds[binary])
		}
		srcRev, _ := asString(build["source_revision"])
		nexRev, _ := asString(build["nexum_revision"])
		verdict, _ := asString(build["verdict"])
		filesCompared, fcOK := asBool(build["files_compared"])
		distinctSigners, dsOK := asBool(build["distinct_signers"])
		digest, dOK := asString(build["artifact_sha256"])
		digestA, daOK := asString(build["artifact_sha256_a"])
		digestB, dbOK := asString(build["artifact_sha256_b"])
		digestsConsistent := dOK && daOK && dbOK && sha256Re.MatchString(digest) && digest == digestA && digest == digestB

		in := DefaultCheckSpeculumBinaryClaimInput()
		in.TopReproduced = topReproduced
		in.HasBuild = hasBuild
		in.SourceRevMatch = hasBuild && srcRev == pins[repo]
		in.NexumRevMatch = hasBuild && nexRev == pins["nexum"]
		in.Verdict = verdict
		in.FilesCompared = fcOK && filesCompared
		in.DistinctSigners = dsOK && distinctSigners
		in.DigestsConsistent = digestsConsistent

		ruling, err := CheckSpeculumBinaryClaim(in)
		if err != nil {
			return gateErrorf("%s: policy error: %v", binary, err)
		}
		if ruling.Ruling != "grant" {
			if ruling.Value == "builds_not_reproduced" {
				return gateErrorf("%s", ruling.Reason)
			}
			return gateErrorf("%s: %s", binary, ruling.Reason)
		}
	}
	return nil
}

// LoadAgentReport reads, validates, and digests <evidenceDir>/<project>.json.
func LoadAgentReport(evidenceDir, project string, pins map[string]string) (string, error) {
	filename := project + ".json"
	raw, err := ReadRegularFile(filepath.Join(evidenceDir, filename), MaxJSONBytes, filename)
	if err != nil {
		return "", err
	}
	doc, err := ParseStrictJSONObject(raw, filename)
	if err != nil {
		return "", err
	}
	hasCaseVariant := false
	for k := range doc {
		lower := strings.ToLower(k)
		if _, isEnv := EnvelopeKeys[lower]; isEnv && k != lower {
			hasCaseVariant = true
			break
		}
	}
	schema, _ := asString(doc["schema"])
	proj, _ := asString(doc["project"])
	status, _ := asString(doc["status"])
	summary, summaryOK := asString(doc["summary"])
	resObj, resOK := asMap(doc["result"])

	envIn := DefaultCheckReportEnvelopeInput()
	envIn.Schema = schema
	envIn.Project = proj
	envIn.ExpectedProject = project
	envIn.Status = status
	envIn.HasSummary = summaryOK && strings.TrimSpace(summary) != ""
	envIn.HasResultObject = resOK
	envIn.HasCaseVariantKey = hasCaseVariant

	ruling, err := CheckReportEnvelope(envIn)
	if err != nil {
		return "", gateErrorf("%s: envelope policy error: %v", filename, err)
	}
	if ruling.Ruling != "grant" {
		return "", gateErrorf("%s: %s", filename, ruling.Reason)
	}
	if err := CheckResults(project, resObj, pins); err != nil {
		return "", err
	}
	return SHA256Bytes(raw), nil
}

// LoadEvidenceBundle validates all pinned SHAs and reports and builds the 9 release ClaimSpecs.
func LoadEvidenceBundle(evidenceDir string) (*EvidenceBundle, error) {
	info, err := os.Lstat(evidenceDir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, gateErrorf("evidence directory does not exist or is not a directory")
	}
	sourceSHAs := make(map[string]string, len(SourceProjects))
	fileDigests := make(map[string]string, len(SourceProjects)+len(ReportProjects))
	for _, project := range SourceProjects {
		pin, digest, err := LoadGitSHAFile(evidenceDir, project)
		if err != nil {
			return nil, err
		}
		sourceSHAs[project] = pin
		fileDigests[project+".sha"] = digest
	}
	for _, project := range ReportProjects {
		digest, err := LoadAgentReport(evidenceDir, project, sourceSHAs)
		if err != nil {
			return nil, err
		}
		fileDigests[project+".json"] = digest
	}

	// Deterministic compact sorted-key JSON matching Python's json.dumps(..., sort_keys=True, separators=(",", ":")).
	conclusionPayload := map[string]any{
		"required_reports": map[string]string{
			"comlink.json":  fileDigests["comlink.json"],
			"nectere.json":  fileDigests["nectere.json"],
			"nexum.json":    fileDigests["nexum.json"],
			"speculum.json": fileDigests["speculum.json"],
		},
		"source_revisions": map[string]string{
			"comlink": sourceSHAs["comlink"],
			"nectere": sourceSHAs["nectere"],
			"nexum":   sourceSHAs["nexum"],
		},
	}
	conclusionJSON, err := json.Marshal(conclusionPayload)
	if err != nil {
		return nil, gateErrorf("failed to marshal conclusion payload: %v", err)
	}
	conclusionDigest := SHA256Bytes(conclusionJSON)

	claims := []ClaimSpec{
		{
			ClaimID:        "source-nexum",
			Statement:      fmt.Sprintf("Pinned nexum source revision %s", sourceSHAs["nexum"]),
			EvidenceSHA256: fileDigests["nexum.sha"],
			Author:         "release-gate",
			Confidence:     1.0,
		},
		{
			ClaimID:        "source-comlink",
			Statement:      fmt.Sprintf("Pinned comlink source revision %s", sourceSHAs["comlink"]),
			EvidenceSHA256: fileDigests["comlink.sha"],
			Author:         "release-gate",
			Confidence:     1.0,
		},
		{
			ClaimID:        "source-nectere",
			Statement:      fmt.Sprintf("Pinned nectere source revision %s", sourceSHAs["nectere"]),
			EvidenceSHA256: fileDigests["nectere.sha"],
			Author:         "release-gate",
			Confidence:     1.0,
		},
		{
			ClaimID:        "capacity-fabrica",
			Statement:      "Independent Fabrica capacity verification passed (status=ok)",
			EvidenceSHA256: fileDigests["fabrica.json"],
			Author:         "fabrica",
			Confidence:     0.95,
		},
		{
			ClaimID:        "test-nexum",
			Statement:      "Nexum test report passed against pinned nexum revision (status=ok)",
			EvidenceSHA256: fileDigests["nexum.json"],
			Author:         "nexum",
			Dependencies:   []string{"source-nexum"},
			Confidence:     0.95,
		},
		{
			ClaimID:        "test-comlink",
			Statement:      "Comlink test report passed against pinned comlink and nexum revisions (status=ok)",
			EvidenceSHA256: fileDigests["comlink.json"],
			Author:         "comlink",
			Dependencies:   []string{"source-comlink", "source-nexum"},
			Confidence:     0.95,
		},
		{
			ClaimID:        "test-nectere",
			Statement:      "Nectere test report passed against pinned nectere and nexum revisions (status=ok)",
			EvidenceSHA256: fileDigests["nectere.json"],
			Author:         "nectere",
			Dependencies:   []string{"source-nectere", "source-nexum"},
			Confidence:     0.95,
		},
		{
			ClaimID:        "build-proof-speculum",
			Statement:      "Speculum reproducible build proof passed across all pinned source revisions (status=ok)",
			EvidenceSHA256: fileDigests["speculum.json"],
			Author:         "speculum",
			Dependencies:   []string{"source-comlink", "source-nectere", "source-nexum"},
			Confidence:     0.98,
		},
		{
			ClaimID:        ConclusionClaimID,
			Statement:      "Release tests and build comparisons passed for the pinned revisions",
			EvidenceSHA256: conclusionDigest,
			Author:         "release-gate",
			Dependencies:   []string{"build-proof-speculum", "test-comlink", "test-nectere", "test-nexum"},
			Confidence:     0.95,
		},
	}

	return &EvidenceBundle{
		SourceSHAs:  sourceSHAs,
		FileDigests: fileDigests,
		Claims:      claims,
	}, nil
}

func validateVestigiumBinary(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", gateErrorf("vestigium binary does not exist or is unreadable")
	}
	if !info.Mode().IsRegular() {
		return "", gateErrorf("vestigium path must point to an executable regular file")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", gateErrorf("vestigium binary is not executable")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", gateErrorf("failed to resolve vestigium path: %v", err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	return abs, nil
}

func runVestigium(vestigiumBin string, args []string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), SubprocessTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, vestigiumBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, gateErrorf("vestigium %s timed out", args[0])
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			rawErr := stderr.Bytes()
			if len(rawErr) == 0 {
				rawErr = stdout.Bytes()
			}
			lines := strings.Split(strings.TrimSpace(string(rawErr)), "\n")
			msg := fmt.Sprintf("exit code %d", exitErr.ExitCode())
			if len(lines) > 0 && lines[0] != "" {
				msg = lines[0]
			}
			return nil, gateErrorf("vestigium %s failed (exit %d): %s", args[0], exitErr.ExitCode(), msg)
		}
		return nil, gateErrorf("failed to execute vestigium %s: %v", args[0], err)
	}
	return ParseStrictJSONObject(stdout.Bytes(), fmt.Sprintf("vestigium %s stdout", args[0]))
}

func stringSlicesEqualSorted(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string(nil), a...)
	bc := append([]string(nil), b...)
	sort.Strings(ac)
	sort.Strings(bc)
	return slices.Equal(ac, bc)
}

func toStringSlice(v any) ([]string, bool) {
	raw, ok := asSlice(v)
	if !ok {
		return nil, false
	}
	out := make([]string, len(raw))
	for i, item := range raw {
		s, ok := asString(item)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func verifyPersistedGraphBytes(
	raw []byte,
	claims []ClaimSpec,
	expectedRevisions map[string]int64,
	expectedStaleIDs map[string]bool,
	expectedDigests map[string]string,
	label string,
) error {
	doc, err := ParseStrictJSONObject(raw, label)
	if err != nil {
		return err
	}
	if s, _ := asString(doc["schema"]); s != GraphSchema {
		return gateErrorf("%s: unexpected persisted schema", label)
	}
	persisted, ok := asSlice(doc["claims"])
	if !ok || len(persisted) != len(claims) {
		return gateErrorf("%s: claim count mismatch", label)
	}
	expectedByID := make(map[string]ClaimSpec, len(claims))
	for _, c := range claims {
		expectedByID[c.ClaimID] = c
	}
	seen := make(map[string]bool, len(claims))
	for _, item := range persisted {
		claim, ok := asMap(item)
		if !ok {
			return gateErrorf("%s: malformed claim object", label)
		}
		cid, ok := asString(claim["id"])
		spec, exists := expectedByID[cid]
		if !ok || !exists || seen[cid] {
			return gateErrorf("%s: bad claim id %q", label, cid)
		}
		seen[cid] = true
		if !eqInt(claim["revision"], expectedRevisions[cid]) {
			return gateErrorf("%s: %s revision mismatch", label, cid)
		}
		if d, _ := asString(claim["evidence_sha256"]); d != expectedDigests[cid] {
			return gateErrorf("%s: %s digest mismatch", label, cid)
		}
		staleVal, staleOK := asBool(claim["stale"])
		if !staleOK || staleVal != expectedStaleIDs[cid] {
			return gateErrorf("%s: %s stale mismatch", label, cid)
		}
		deps, depsOK := toStringSlice(claim["dependencies"])
		if !depsOK || !stringSlicesEqualSorted(deps, spec.Dependencies) {
			return gateErrorf("%s: %s deps mismatch", label, cid)
		}
	}
	if len(seen) != len(expectedByID) {
		return gateErrorf("%s: missing expected claims", label)
	}
	return nil
}

func computeDistinctDigest(originalDigest string) (string, error) {
	candidate := SHA256Bytes([]byte("release-invalidation-probe:" + originalDigest))
	if candidate == originalDigest {
		candidate = SHA256Bytes([]byte("release-invalidation-probe-alt:" + originalDigest))
	}
	if !sha256Re.MatchString(candidate) || candidate == originalDigest {
		return "", gateErrorf("failed to derive distinct digest")
	}
	return candidate, nil
}

func verifyFreshGraph(vestigiumBin, graphPath string, claims []ClaimSpec, evalAt string) error {
	expectedByID := make(map[string]ClaimSpec, len(claims))
	for _, c := range claims {
		expectedByID[c.ClaimID] = c
	}
	staleDoc, err := runVestigium(vestigiumBin, []string{"stale", "-file", graphPath, "-at", evalAt})
	if err != nil {
		return err
	}
	if !eqInt(staleDoc["total_claims"], int64(len(claims))) {
		return gateErrorf("fresh graph total_claims mismatch")
	}
	queue, qOK := asSlice(staleDoc["revalidation_queue"])
	if !eqInt(staleDoc["stale_count"], 0) || !qOK || len(queue) != 0 {
		return gateErrorf("fresh graph has stale claims")
	}

	listDoc, err := runVestigium(vestigiumBin, []string{"list", "-file", graphPath, "-at", evalAt})
	if err != nil {
		return err
	}
	if s, _ := asString(listDoc["schema"]); s != GraphSchema || !eqInt(listDoc["count"], int64(len(claims))) {
		return gateErrorf("fresh list header mismatch")
	}
	listed, ok := asSlice(listDoc["claims"])
	if !ok || len(listed) != len(claims) {
		return gateErrorf("fresh list missing claims")
	}
	seen := make(map[string]bool, len(claims))
	for _, item := range listed {
		entry, ok := asMap(item)
		if !ok {
			return gateErrorf("malformed fresh list entry")
		}
		claim, ok := asMap(entry["claim"])
		if !ok {
			return gateErrorf("malformed fresh list entry")
		}
		cid, ok := asString(claim["id"])
		spec, exists := expectedByID[cid]
		if !ok || !exists || seen[cid] {
			return gateErrorf("unexpected claim %q", cid)
		}
		seen[cid] = true
		eStale, esOK := asBool(entry["stale"])
		eExpired, eeOK := asBool(entry["expired"])
		if !esOK || !eeOK || eStale || eExpired {
			return gateErrorf("%s not fresh", cid)
		}
		cStale, csOK := asBool(claim["stale"])
		if !csOK || cStale || !eqInt(claim["revision"], 1) {
			return gateErrorf("%s unexpected revision/stale", cid)
		}
		if d, _ := asString(claim["evidence_sha256"]); d != spec.EvidenceSHA256 {
			return gateErrorf("%s digest mismatch", cid)
		}
		deps, depsOK := toStringSlice(claim["dependencies"])
		if !depsOK || !stringSlicesEqualSorted(deps, spec.Dependencies) {
			return gateErrorf("%s deps mismatch", cid)
		}
	}
	if len(seen) != len(expectedByID) {
		return gateErrorf("fresh graph missing claims")
	}

	prov, err := runVestigium(vestigiumBin, []string{"provenance", "-file", graphPath, "-id", ConclusionClaimID, "-at", evalAt})
	if err != nil {
		return err
	}
	pStale, psOK := asBool(prov["stale"])
	pExp, peOK := asBool(prov["expired"])
	if !psOK || !peOK || pStale || pExp || !eqInt(prov["depth"], 2) {
		return gateErrorf("conclusion provenance invalid")
	}
	ancestors, ok := asSlice(prov["ancestors"])
	if !ok {
		return gateErrorf("conclusion provenance missing ancestors")
	}
	ancSet := make(map[string]struct{}, len(ancestors))
	for _, a := range ancestors {
		if m, ok := asMap(a); ok {
			if id, ok := asString(m["id"]); ok {
				ancSet[id] = struct{}{}
			}
		}
	}
	ancIDs := make([]string, 0, len(ancSet))
	for id := range ancSet {
		ancIDs = append(ancIDs, id)
	}
	if !stringSlicesEqualSorted(ancIDs, ExpectedConclusionAncestors) {
		return gateErrorf("conclusion ancestors mismatch")
	}
	return nil
}

func verifyScratchInvalidation(
	vestigiumBin, scratchPath, freshPath string,
	freshBytes []byte,
	claims []ClaimSpec,
	probeDigest, probeAt string,
) (map[string]any, error) {
	expectedByID := make(map[string]ClaimSpec, len(claims))
	for _, c := range claims {
		expectedByID[c.ClaimID] = c
	}
	origNexum := expectedByID[NexumClaimID]

	rev, err := runVestigium(vestigiumBin, []string{
		"revise", "-file", scratchPath, "-id", NexumClaimID, "-sha256", probeDigest, "-at", probeAt,
	})
	if err != nil {
		return nil, err
	}
	revClaim, ok := asMap(rev["claim"])
	if !ok {
		return nil, gateErrorf("revise returned wrong claim")
	}
	if id, _ := asString(revClaim["id"]); id != NexumClaimID {
		return nil, gateErrorf("revise returned wrong claim")
	}
	prevRev, _ := asInt64(rev["previous_revision"])
	newRev, _ := asInt64(revClaim["revision"])
	prevDig, _ := asString(rev["previous_evidence_sha256"])
	if prevDig != origNexum.EvidenceSHA256 {
		return nil, gateErrorf("revise previous digest mismatch")
	}
	newDig, _ := asString(revClaim["evidence_sha256"])
	if stmt, _ := asString(revClaim["statement"]); stmt != origNexum.Statement {
		return nil, gateErrorf("non-digest metadata altered")
	}
	if auth, _ := asString(revClaim["author"]); auth != origNexum.Author {
		return nil, gateErrorf("non-digest metadata altered")
	}
	revStale, revStaleOK := asBool(revClaim["stale"])
	revInv, revInvOK := toStringSlice(rev["invalidated_dependents"])
	if !revInvOK || len(revInv) != len(ExpectedAffectedIDs) || !stringSlicesEqualSorted(revInv, ExpectedAffectedIDs) {
		return nil, gateErrorf("invalidated_dependents mismatch")
	}

	staleDoc, err := runVestigium(vestigiumBin, []string{"stale", "-file", scratchPath, "-at", probeAt})
	if err != nil {
		return nil, err
	}
	totalClaims, _ := asInt64(staleDoc["total_claims"])
	staleCount, _ := asInt64(staleDoc["stale_count"])
	queue, qOK := asSlice(staleDoc["revalidation_queue"])
	if !qOK || len(queue) != len(ExpectedAffectedIDs) {
		return nil, gateErrorf("scratch revalidation_queue length mismatch")
	}

	queueIDs := make([]string, 0, len(queue))
	compactQueue := make([]map[string]any, 0, len(queue))
	for idx, rawItem := range queue {
		prio := int64(idx + 1)
		item, ok := asMap(rawItem)
		if !ok {
			return nil, gateErrorf("malformed queue item")
		}
		cid, ok := asString(item["claim_id"])
		if !ok {
			return nil, gateErrorf("malformed queue item")
		}
		expVal, expOK := asBool(item["expired"])
		if !eqInt(item["priority"], prio) || !expOK || expVal {
			return nil, gateErrorf("%s invalid priority/expiry", cid)
		}
		reasons, ok := asSlice(item["reasons"])
		if !ok || len(reasons) == 0 {
			return nil, gateErrorf("%s missing stale reasons", cid)
		}
		compactReasons := make([]map[string]any, 0, len(reasons))
		for _, rawR := range reasons {
			r, ok := asMap(rawR)
			if !ok {
				return nil, gateErrorf("%s unexpected stale reason", cid)
			}
			srcID, _ := asString(r["source_id"])
			kind, _ := asString(r["kind"])
			if srcID != NexumClaimID || (kind != "upstream_revised" && kind != "upstream_stale") {
				return nil, gateErrorf("%s unexpected stale reason", cid)
			}
			viaID, _ := asString(r["via_id"])
			compactReasons = append(compactReasons, map[string]any{
				"kind":      kind,
				"source_id": srcID,
				"via_id":    viaID,
			})
		}
		blocking, ok := toStringSlice(item["blocking_dependencies"])
		if !ok {
			return nil, gateErrorf("%s missing blocking_dependencies", cid)
		}
		depthVal, _ := asInt64(item["depth"])
		if cid == ConclusionClaimID {
			if depthVal != 2 || !stringSlicesEqualSorted(blocking, ExpectedDirectAffectedIDs) {
				return nil, gateErrorf("conclusion queue metadata mismatch")
			}
		} else {
			if depthVal != 1 || len(blocking) != 0 {
				return nil, gateErrorf("direct dependent %s queue metadata mismatch", cid)
			}
		}
		queueIDs = append(queueIDs, cid)
		compactQueue = append(compactQueue, map[string]any{
			"priority":              prio,
			"claim_id":              cid,
			"depth":                 depthVal,
			"blocking_dependencies": blocking,
			"reasons":               compactReasons,
		})
	}

	listDoc, err := runVestigium(vestigiumBin, []string{"list", "-file", scratchPath, "-at", probeAt})
	if err != nil {
		return nil, err
	}
	listed, ok := asSlice(listDoc["claims"])
	if !eqInt(listDoc["count"], int64(len(claims))) || !ok || len(listed) != len(claims) {
		return nil, gateErrorf("scratch list count mismatch")
	}
	var staleIDs, freshIDs []string
	for _, rawEntry := range listed {
		entry, ok := asMap(rawEntry)
		if !ok {
			return nil, gateErrorf("malformed scratch list entry")
		}
		claim, ok := asMap(entry["claim"])
		if !ok {
			return nil, gateErrorf("malformed scratch list entry")
		}
		cid, ok := asString(claim["id"])
		spec, exists := expectedByID[cid]
		eExp, eeOK := asBool(entry["expired"])
		if !ok || !exists || !eeOK || eExp {
			return nil, gateErrorf("bad scratch claim %q", cid)
		}
		eStale, esOK := asBool(entry["stale"])
		if !esOK {
			return nil, gateErrorf("%s non-boolean stale flag", cid)
		}
		if eStale {
			staleIDs = append(staleIDs, cid)
		} else {
			freshIDs = append(freshIDs, cid)
		}
		if cid != NexumClaimID {
			if !eqInt(claim["revision"], 1) {
				return nil, gateErrorf("non-target claim %s mutated", cid)
			}
			if d, _ := asString(claim["evidence_sha256"]); d != spec.EvidenceSHA256 {
				return nil, gateErrorf("non-target claim %s mutated", cid)
			}
		}
	}

	prov, err := runVestigium(vestigiumBin, []string{"provenance", "-file", scratchPath, "-id", ConclusionClaimID, "-at", probeAt})
	if err != nil {
		return nil, err
	}
	pStale, psOK := asBool(prov["stale"])
	pExp, peOK := asBool(prov["expired"])
	provReasons, ok := asSlice(prov["stale_reasons"])
	if !ok || len(provReasons) == 0 {
		return nil, gateErrorf("conclusion provenance missing stale_reasons")
	}
	for _, rawR := range provReasons {
		r, ok := asMap(rawR)
		if !ok {
			return nil, gateErrorf("conclusion reason source mismatch")
		}
		if srcID, _ := asString(r["source_id"]); srcID != NexumClaimID {
			return nil, gateErrorf("conclusion reason source mismatch")
		}
	}

	freshAfter, err := ReadRegularFile(freshPath, MaxJSONBytes, "memory.json")
	if err != nil {
		return nil, err
	}

	expectedFreshWithNexum := append([]string{NexumClaimID}, ExpectedUnaffectedIDs...)
	probeIn := DefaultCheckInvalidationProbeInput()
	if prevRev >= 0 {
		probeIn.PrevRevision = uint64(prevRev)
	}
	if newRev >= 0 {
		probeIn.NewRevision = uint64(newRev)
	}
	probeIn.DigestChanged = newDig == probeDigest && probeDigest != origNexum.EvidenceSHA256
	probeIn.SourceStale = !revStaleOK || revStale
	if totalClaims >= 0 {
		probeIn.TotalClaims = uint64(totalClaims)
	}
	if staleCount >= 0 {
		probeIn.StaleCount = uint64(staleCount)
	}
	probeIn.AffectedExactMatch = stringSlicesEqualSorted(staleIDs, ExpectedAffectedIDs) && stringSlicesEqualSorted(queueIDs, ExpectedAffectedIDs)
	probeIn.UnaffectedExactMatch = stringSlicesEqualSorted(freshIDs, expectedFreshWithNexum)
	probeIn.ConclusionLast = len(queueIDs) > 0 && queueIDs[len(queueIDs)-1] == ConclusionClaimID
	probeIn.ConclusionStale = psOK && pStale
	probeIn.ConclusionExpired = !peOK || pExp
	probeIn.OriginalPreserved = bytes.Equal(freshAfter, freshBytes)

	ruling, err := CheckInvalidationProbe(probeIn)
	if err != nil {
		return nil, gateErrorf("invalidation probe policy error: %v", err)
	}
	if ruling.Ruling != "grant" {
		return nil, gateErrorf("%s", ruling.Reason)
	}

	scratchBytes, err := ReadRegularFile(scratchPath, MaxJSONBytes, "scratch-memory.json")
	if err != nil {
		return nil, err
	}
	expRevs := make(map[string]int64, len(claims))
	expDigs := make(map[string]string, len(claims))
	expStale := make(map[string]bool, len(ExpectedAffectedIDs))
	for _, id := range ExpectedAffectedIDs {
		expStale[id] = true
	}
	for _, c := range claims {
		if c.ClaimID == NexumClaimID {
			expRevs[c.ClaimID] = 2
			expDigs[c.ClaimID] = probeDigest
		} else {
			expRevs[c.ClaimID] = 1
			expDigs[c.ClaimID] = c.EvidenceSHA256
		}
	}
	if err := verifyPersistedGraphBytes(scratchBytes, claims, expRevs, expStale, expDigs, "scratch-memory.json"); err != nil {
		return nil, err
	}

	unaffected := append([]string(nil), ExpectedUnaffectedIDs...)
	sort.Strings(unaffected)
	return map[string]any{
		"revised_claim_id":         NexumClaimID,
		"previous_revision":        1,
		"revised_revision":         2,
		"previous_evidence_sha256": origNexum.EvidenceSHA256,
		"revised_evidence_sha256":  probeDigest,
		"affected_claim_ids":       queueIDs,
		"unaffected_claim_ids":     unaffected,
		"revalidation_queue":       compactQueue,
	}, nil
}

func atomicWriteBytes(target string, data []byte) error {
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return gateErrorf("refusing to overwrite symlink output target %s", filepath.Base(target))
		}
		if info.IsDir() {
			return gateErrorf("output target %s is a directory", filepath.Base(target))
		}
	}
	f, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return gateErrorf("failed to write %s", filepath.Base(target))
	}
	tmpPath := f.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return gateErrorf("failed to write %s", filepath.Base(target))
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return gateErrorf("failed to write %s", filepath.Base(target))
	}
	if err := f.Close(); err != nil {
		cleanup()
		return gateErrorf("failed to write %s", filepath.Base(target))
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		cleanup()
		return gateErrorf("failed to write %s", filepath.Base(target))
	}
	if err := os.Rename(tmpPath, target); err != nil {
		cleanup()
		return gateErrorf("failed to write %s", filepath.Base(target))
	}
	return nil
}

// ExecuteGate builds, verifies, probes, and persists the Vestigium release claim graph.
func ExecuteGate(vestigiumPath, evidenceDir, outDir string, nowUTC *time.Time) (map[string]any, error) {
	vestigiumBin, err := validateVestigiumBinary(vestigiumPath)
	if err != nil {
		return nil, err
	}
	bundle, err := LoadEvidenceBundle(evidenceDir)
	if err != nil {
		return nil, err
	}
	if info, err := os.Lstat(outDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, gateErrorf("output path is not a directory")
		}
		for _, name := range []string{"memory.json", "vestigium.json"} {
			cand := filepath.Join(outDir, name)
			if ci, err := os.Lstat(cand); err == nil {
				if ci.Mode()&os.ModeSymlink != 0 {
					return nil, gateErrorf("refusing to overwrite symlink output target %s", name)
				}
				if !ci.Mode().IsRegular() {
					return nil, gateErrorf("invalid output target %s", name)
				}
			}
		}
	}

	createdDT := time.Now().UTC()
	if nowUTC != nil {
		createdDT = nowUTC.UTC()
	}
	createdDT = createdDT.Truncate(time.Second)
	createdAt := FormatRFC3339UTC(createdDT)
	probeAt := FormatRFC3339UTC(createdDT.Add(time.Minute))
	expiryAt := FormatRFC3339UTC(createdDT.Add(24 * time.Hour))

	freshRevs := make(map[string]int64, len(bundle.Claims))
	freshDigs := make(map[string]string, len(bundle.Claims))
	for _, c := range bundle.Claims {
		freshRevs[c.ClaimID] = 1
		freshDigs[c.ClaimID] = c.EvidenceSHA256
	}

	tmpDir, err := os.MkdirTemp("", "release-claims-*")
	if err != nil {
		return nil, gateErrorf("failed to create temp directory: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	freshGraph := filepath.Join(tmpDir, "memory.json")
	scratchGraph := filepath.Join(tmpDir, "scratch-memory.json")

	for _, spec := range bundle.Claims {
		addArgs := []string{
			"add",
			"-file", freshGraph,
			"-id", spec.ClaimID,
			"-statement", spec.Statement,
			"-sha256", spec.EvidenceSHA256,
			"-author", spec.Author,
			"-confidence", fmt.Sprintf("%.2f", spec.Confidence),
			"-expiry", expiryAt,
			"-at", createdAt,
		}
		if len(spec.Dependencies) > 0 {
			addArgs = append(addArgs, "-deps", strings.Join(spec.Dependencies, ","))
		}
		added, err := runVestigium(vestigiumBin, addArgs)
		if err != nil {
			return nil, err
		}
		if id, _ := asString(added["id"]); id != spec.ClaimID {
			return nil, gateErrorf("add mismatch for %s", spec.ClaimID)
		}
		if dig, _ := asString(added["evidence_sha256"]); dig != spec.EvidenceSHA256 {
			return nil, gateErrorf("add mismatch for %s", spec.ClaimID)
		}
		aStale, asOK := asBool(added["stale"])
		if !eqInt(added["revision"], 1) || !asOK || aStale {
			return nil, gateErrorf("add non-fresh for %s", spec.ClaimID)
		}
	}

	if err := verifyFreshGraph(vestigiumBin, freshGraph, bundle.Claims, createdAt); err != nil {
		return nil, err
	}
	freshBytes, err := ReadRegularFile(freshGraph, MaxJSONBytes, "memory.json")
	if err != nil {
		return nil, err
	}
	if err := verifyPersistedGraphBytes(freshBytes, bundle.Claims, freshRevs, map[string]bool{}, freshDigs, "memory.json"); err != nil {
		return nil, err
	}
	freshSHA256 := SHA256Bytes(freshBytes)

	if err := os.WriteFile(scratchGraph, freshBytes, 0o600); err != nil {
		return nil, gateErrorf("failed to write scratch graph: %v", err)
	}
	probeDigest, err := computeDistinctDigest(bundle.FileDigests["nexum.sha"])
	if err != nil {
		return nil, err
	}
	probeResult, err := verifyScratchInvalidation(vestigiumBin, scratchGraph, freshGraph, freshBytes, bundle.Claims, probeDigest, probeAt)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, gateErrorf("failed to create output directory")
	}
	outMemory := filepath.Join(outDir, "memory.json")
	outReport := filepath.Join(outDir, "vestigium.json")
	if err := atomicWriteBytes(outMemory, freshBytes); err != nil {
		return nil, err
	}
	if err := verifyFreshGraph(vestigiumBin, outMemory, bundle.Claims, createdAt); err != nil {
		return nil, err
	}
	persistedBytes, err := ReadRegularFile(outMemory, MaxJSONBytes, "memory.json")
	if err != nil {
		return nil, err
	}
	if SHA256Bytes(persistedBytes) != freshSHA256 {
		return nil, gateErrorf("persisted memory.json digest changed")
	}

	affectedIDs := probeResult["affected_claim_ids"].([]string)
	unaffectedIDs := probeResult["unaffected_claim_ids"].([]string)
	resultObj := map[string]any{
		"evaluated_at":             createdAt,
		"probe_evaluated_at":       probeAt,
		"expiry":                   expiryAt,
		"graph_file":               "memory.json",
		"graph_schema":             GraphSchema,
		"graph_sha256":             freshSHA256,
		"graph_bytes":              len(freshBytes),
		"total_claims":             len(bundle.Claims),
		"stale_before_revision":    0,
		"original_graph_preserved": true,
		"source_revisions":         bundle.SourceSHAs,
		"evidence_digests":         bundle.FileDigests,
	}
	for k, v := range probeResult {
		resultObj[k] = v
	}

	report := map[string]any{
		"schema":  ReportSchema,
		"project": "vestigium",
		"status":  "ok",
		"summary": fmt.Sprintf(
			"Verified %d fresh release claims in memory.json. Revising %s digest in scratch copy invalidated %d affected claims (%s) while keeping %d unrelated claims fresh (%s).",
			len(bundle.Claims),
			NexumClaimID,
			len(affectedIDs),
			strings.Join(affectedIDs, ", "),
			len(unaffectedIDs),
			strings.Join(unaffectedIDs, ", "),
		),
		"result": resultObj,
	}

	encoded, err := marshalPrettyJSON(report)
	if err != nil {
		return nil, gateErrorf("failed to encode vestigium.json: %v", err)
	}
	if err := atomicWriteBytes(outReport, encoded); err != nil {
		return nil, err
	}
	return report, nil
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RunReleaseClaimsCLI implements the release_claims CLI entrypoint.
func RunReleaseClaimsCLI(args []string, stderr io.Writer) int {
	var vestigiumPath, evidenceDir, outDir string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		takeVal := func(prefix string) (string, bool) {
			if strings.HasPrefix(arg, prefix+"=") {
				return strings.TrimPrefix(arg, prefix+"="), true
			}
			if arg == prefix && i+1 < len(args) {
				i++
				return args[i], true
			}
			return "", false
		}
		if v, ok := takeVal("--vestigium"); ok {
			vestigiumPath = v
		} else if v, ok := takeVal("-vestigium"); ok {
			vestigiumPath = v
		} else if v, ok := takeVal("--evidence"); ok {
			evidenceDir = v
		} else if v, ok := takeVal("-evidence"); ok {
			evidenceDir = v
		} else if v, ok := takeVal("--out"); ok {
			outDir = v
		} else if v, ok := takeVal("-out"); ok {
			outDir = v
		} else if arg == "-h" || arg == "--help" {
			fmt.Fprintln(stderr, "Usage: release_claims --vestigium PATH --evidence DIR --out DIR")
			return 2
		} else {
			fmt.Fprintf(stderr, "release_claims: unexpected argument %q\n", arg)
			return 2
		}
	}
	if strings.TrimSpace(vestigiumPath) == "" || strings.TrimSpace(evidenceDir) == "" || strings.TrimSpace(outDir) == "" {
		fmt.Fprintln(stderr, "release_claims: --vestigium, --evidence, and --out are required")
		return 2
	}
	if _, err := ExecuteGate(vestigiumPath, evidenceDir, outDir, nil); err != nil {
		fmt.Fprintf(stderr, "release_claims: %v\n", err)
		return 1
	}
	return 0
}
