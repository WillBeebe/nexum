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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ExitOK       = 0
	ExitError    = 1
	ExitMismatch = 2
	ExitMissing  = 3
)

var (
	Binaries           = []string{"nex", "comlink", "dag-ctl"}
	RequiredBuildFiles = []string{
		"revision.txt",
		"recipe.txt",
		"a/artifact",
		"a/public.json",
		"a/attestation.json",
		"b/artifact",
		"b/public.json",
		"b/attestation.json",
	}

	hex64Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	codeRe         = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	signerRe       = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	nexumPinRe     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	compareTimeout = 60 * time.Second
)

func hashFileStream(path string) (hexDigest string, size int64, nonWS bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, false, err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 65536)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = h.Write(chunk)
			size += int64(n)
			if !nonWS && len(bytes.TrimSpace(chunk)) > 0 {
				nonWS = true
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", 0, false, rerr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), size, nonWS, nil
}

func readCapped(path string, limit int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, true, nil
	}
	return data, false, nil
}

func samePinnedKey(pathA, pathB string) bool {
	ra, overA, errA := readCapped(pathA, 1<<20)
	rb, overB, errB := readCapped(pathB, 1<<20)
	if errA != nil || errB != nil || overA || overB {
		return false
	}
	if !utf8.Valid(ra) || !utf8.Valid(rb) {
		return false
	}
	var oa, ob map[string]any
	if err := json.Unmarshal(ra, &oa); err != nil || len(oa) == 0 {
		return false
	}
	if err := json.Unmarshal(rb, &ob); err != nil || len(ob) == 0 {
		return false
	}
	if bytes.Equal(ra, rb) {
		return true
	}
	for _, k := range []string{"public_id", "ed25519_sha256"} {
		va, oka := asString(oa[k])
		vb, okb := asString(ob[k])
		if oka && okb && va != "" && va == vb {
			return true
		}
	}
	pa, oka := asMap(oa["public"])
	pb, okb := asMap(ob["public"])
	if oka && okb {
		for _, k := range []string{"signing_key", "signing"} {
			va, okva := asString(pa[k])
			vb, okvb := asString(pb[k])
			if okva && okvb && va != "" && va == vb {
				return true
			}
		}
	}
	return false
}

func checkLayout(binDir string) (missing []string, unsafe []string) {
	kind := func(p string, isDir bool) string {
		info, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "missing"
			}
			return "unsafe"
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "unsafe"
		}
		if isDir {
			if info.IsDir() {
				return "ok"
			}
			return "unsafe"
		}
		if info.Mode().IsRegular() {
			return "ok"
		}
		return "unsafe"
	}

	ds := map[string]string{"": kind(binDir, true)}
	for _, sub := range []string{"a", "b"} {
		if ds[""] != "ok" {
			ds[sub] = ds[""]
		} else {
			ds[sub] = kind(filepath.Join(binDir, sub), true)
		}
	}
	for _, rel := range RequiredBuildFiles {
		par := ""
		if idx := strings.IndexByte(rel, '/'); idx >= 0 {
			par = rel[:idx]
		}
		st := ds[par]
		if st == "ok" {
			st = kind(filepath.Join(binDir, filepath.FromSlash(rel)), false)
		}
		if st == "missing" {
			missing = append(missing, rel)
		} else if st != "ok" {
			unsafe = append(unsafe, rel)
		}
	}
	return missing, unsafe
}

func makeBinaryErr(code string, base map[string]any, extra map[string]any) map[string]any {
	out := map[string]any{
		"status":       "error",
		"verdict":      "unverifiable",
		"reason_codes": []string{code},
	}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func verifySpeculumReport(
	rc int,
	stdout string,
	rev, rsha, asha string,
	asz int64,
	bsha string,
	bsz int64,
	base map[string]any,
) map[string]any {
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.UseNumber()
	var rep map[string]any
	if err := dec.Decode(&rep); err != nil {
		return makeBinaryErr("invalid_speculum_report", base, nil)
	}
	res, resOK := asMap(rep["result"])
	if s, _ := asString(rep["schema"]); s != ReportSchema || !resOK {
		return makeBinaryErr("invalid_speculum_report", base, nil)
	}
	if p, _ := asString(rep["project"]); p != "speculum" {
		return makeBinaryErr("invalid_speculum_report", base, nil)
	}
	if rs, _ := asString(res["schema"]); rs != "speculum/comparison-report/v1" {
		return makeBinaryErr("invalid_speculum_report", base, nil)
	}

	aa, aaOK := asMap(res["attestation_a"])
	ab, abOK := asMap(res["attestation_b"])
	fc, fcOK := asMap(res["file_comparison"])
	fks, fksSliceOK := asSlice(res["file_checks"])

	sidA, sidAOK := asString(aa["signer_id"])
	sidB, sidBOK := asString(ab["signer_id"])
	edA, edAOK := asString(aa["signer_ed25519_sha256"])
	edB, edBOK := asString(ab["signer_ed25519_sha256"])

	fksOK := false
	if fksSliceOK && len(fks) == 2 {
		sides := map[string]bool{}
		allMatch := true
		for _, item := range fks {
			c, ok := asMap(item)
			if !ok {
				allMatch = false
				break
			}
			side, _ := asString(c["side"])
			sides[side] = true
			expSHA, expSize := bsha, bsz
			if side == "a" {
				expSHA, expSize = asha, asz
			}
			ma, maOK := asBool(c["matches_attested"])
			actSHA, _ := asString(c["actual_sha256"])
			if !maOK || !ma || actSHA != expSHA || !eqInt(c["actual_size"], expSize) {
				allMatch = false
				break
			}
		}
		fksOK = allMatch && sides["a"] && sides["b"] && len(sides) == 2
	}

	issuesEmpty := res["issues"] == nil
	if !issuesEmpty {
		if iss, ok := asSlice(res["issues"]); ok && len(iss) == 0 {
			issuesEmpty = true
		}
	}

	distinctSigners, dsOK := asBool(res["distinct_signers"])
	srcRevMatch, srmOK := asBool(res["source_revision_match"])
	recDigMatch, rdmOK := asBool(res["recipe_digest_match"])
	filesCompared, fcompOK := asBool(res["files_compared"])
	aaVer, aaVerOK := asBool(aa["verified"])
	abVer, abVerOK := asBool(ab["verified"])

	strEq := func(m map[string]any, key, want string) bool {
		if m == nil {
			return false
		}
		s, ok := asString(m[key])
		return ok && s == want
	}

	pairOK := aaOK && abOK && fcOK && fksOK &&
		dsOK && distinctSigners &&
		srmOK && srcRevMatch &&
		rdmOK && recDigMatch &&
		fcompOK && filesCompared &&
		issuesEmpty &&
		strEq(res, "source_revision", rev) &&
		strEq(res, "expected_source_revision", rev) &&
		strEq(res, "recipe_digest", rsha) &&
		strEq(res, "expected_recipe_digest", rsha) &&
		aaVerOK && aaVer && abVerOK && abVer &&
		sidAOK && sidBOK && signerRe.MatchString(sidA) && signerRe.MatchString(sidB) && sidA != sidB &&
		edAOK && edBOK && hex64Re.MatchString(edA) && hex64Re.MatchString(edB) && edA != edB &&
		strEq(aa, "artifact_sha256", asha) && strEq(ab, "artifact_sha256", bsha) &&
		eqInt(aa["artifact_size"], asz) && eqInt(ab["artifact_size"], bsz) &&
		strEq(aa, "source_revision", rev) && strEq(ab, "source_revision", rev) &&
		strEq(aa, "recipe_digest", rsha) && strEq(ab, "recipe_digest", rsha) &&
		strEq(fc, "sha256_a", asha) && strEq(fc, "sha256_b", bsha) &&
		eqInt(fc["size_a"], asz) && eqInt(fc["size_b"], bsz)

	repStatus, _ := asString(rep["status"])
	resStatus, _ := asString(res["status"])
	resVerdict, _ := asString(res["verdict"])
	artMatch, artMatchOK := asBool(res["artifact_digest_match"])
	byteEq, byteEqOK := asBool(fc["byte_equal"])
	offVal, offOK := asInt64(fc["first_diff_offset"])
	hasValidOff := fcOK && offOK && offVal >= 0
	noFirstDiffOff := fcOK && fc["first_diff_offset"] == nil

	sm, smOK := asMap(res["signed_mismatch"])
	smValid := smOK && hasValidOff &&
		strEq(sm, "artifact_sha256_a", asha) &&
		strEq(sm, "artifact_sha256_b", bsha) &&
		strEq(sm, "signer_id_a", sidA) &&
		strEq(sm, "signer_id_b", sidB) &&
		eqInt(sm["first_diff_offset"], offVal)

	// Normalize non-nil but invalid first_diff_offset into pairOK failure for reproduced branch.
	in := DefaultCompareBinaryVerdictInput()
	in.PairOk = pairOK && artMatchOK && byteEqOK && (noFirstDiffOff || hasValidOff)
	if rc >= 0 {
		in.ExitCode = uint64(rc)
	}
	in.ReportStatus = repStatus
	in.ResultStatus = resStatus
	in.ResultVerdict = resVerdict
	in.ArtifactDigestMatch = artMatchOK && artMatch
	in.HashesEqual = asha == bsha
	in.SizesEqual = asz == bsz
	in.ByteEqual = byteEqOK && byteEq
	in.HasFirstDiffOffset = !noFirstDiffOff && hasValidOff
	in.SignedMismatchValid = smValid

	decision, derr := CompareBinaryVerdict(in)
	if derr == nil && decision.Verdict == "reproduced" {
		out := map[string]any{
			"status":           decision.Status,
			"verdict":          decision.Verdict,
			"artifact_sha256":  asha,
			"artifact_size":    asz,
			"signer_id_a":      sidA,
			"signer_id_b":      sidB,
			"distinct_signers": true,
			"files_compared":   true,
		}
		for k, v := range base {
			out[k] = v
		}
		return out
	}
	if derr == nil && decision.Verdict == "signed_mismatch" {
		out := map[string]any{
			"status":            decision.Status,
			"verdict":           decision.Verdict,
			"artifact_size_a":   asz,
			"artifact_size_b":   bsz,
			"first_diff_offset": offVal,
			"signer_id_a":       sidA,
			"signer_id_b":       sidB,
			"distinct_signers":  true,
			"files_compared":    true,
		}
		for k, v := range base {
			out[k] = v
		}
		return out
	}

	var codes []string
	seenCodes := map[string]bool{}
	if issues, ok := asSlice(res["issues"]); ok {
		for _, item := range issues {
			m, ok := asMap(item)
			if !ok {
				continue
			}
			c, ok := asString(m["code"])
			if ok && codeRe.MatchString(c) && !seenCodes[c] {
				seenCodes[c] = true
				codes = append(codes, c)
			}
		}
	}
	if len(codes) == 0 {
		codes = []string{"verification_failed"}
	}
	out := map[string]any{
		"status":           "error",
		"verdict":          "unverifiable",
		"distinct_signers": dsOK && distinctSigners,
		"files_compared":   fcompOK && filesCompared,
		"reason_codes":     codes,
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

func isAllPrintable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func verifyBinary(speculumBin, root, name string) map[string]any {
	d := filepath.Join(root, name)
	missing, unsafe := checkLayout(d)
	if len(missing) > 0 {
		codes := []string{"missing_data"}
		if len(unsafe) > 0 {
			codes = append(codes, "unsafe_file")
		}
		return map[string]any{
			"status":        "error",
			"verdict":       "missing",
			"missing_files": missing,
			"reason_codes":  codes,
		}
	}
	if len(unsafe) > 0 {
		return makeBinaryErr("unsafe_file", nil, nil)
	}

	revRaw, revOver, err := readCapped(filepath.Join(d, "revision.txt"), 4096)
	if err != nil || !utf8.Valid(revRaw) {
		return makeBinaryErr("invalid_revision", nil, nil)
	}
	if revOver {
		return makeBinaryErr("invalid_revision", nil, nil)
	}
	rev := strings.TrimSpace(string(revRaw))
	if len(rev) > 256 || !isAllPrintable(rev) || strings.ContainsAny(rev, `/\`) {
		return makeBinaryErr("invalid_revision", nil, nil)
	}
	if rev == "" {
		return makeBinaryErr("empty_revision", nil, nil)
	}

	recipe, recOver, err := readCapped(filepath.Join(d, "recipe.txt"), 1<<20)
	if err != nil {
		return makeBinaryErr("read_error", map[string]any{"source_revision": rev}, nil)
	}
	if recOver {
		return makeBinaryErr("oversized_recipe", nil, nil)
	}
	rsha := SHA256Bytes(recipe)
	if len(bytes.TrimSpace(recipe)) == 0 {
		return makeBinaryErr("empty_recipe", map[string]any{"source_revision": rev}, nil)
	}

	asha, asz, _, err := hashFileStream(filepath.Join(d, "a", "artifact"))
	if err != nil {
		return makeBinaryErr("read_error", map[string]any{"source_revision": rev}, nil)
	}
	bsha, bsz, _, err := hashFileStream(filepath.Join(d, "b", "artifact"))
	if err != nil {
		return makeBinaryErr("read_error", map[string]any{"source_revision": rev}, nil)
	}

	base := map[string]any{
		"source_revision":   rev,
		"recipe_sha256":     rsha,
		"artifact_sha256_a": asha,
		"artifact_sha256_b": bsha,
	}

	var pins []string
	for _, line := range bytes.Split(recipe, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if bytes.HasPrefix(line, []byte("nexum=")) {
			pins = append(pins, string(line[6:]))
		}
	}
	if len(pins) == 1 && nexumPinRe.MatchString(pins[0]) {
		base["nexum_revision"] = pins[0]
	}

	if samePinnedKey(filepath.Join(d, "a", "public.json"), filepath.Join(d, "b", "public.json")) {
		return makeBinaryErr("same_signer", base, map[string]any{"distinct_signers": false})
	}

	ctx, cancel := context.WithTimeout(context.Background(), compareTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, speculumBin,
		"compare",
		"--attestation-a", filepath.Join(d, "a", "attestation.json"),
		"--key-a", filepath.Join(d, "a", "public.json"),
		"--attestation-b", filepath.Join(d, "b", "attestation.json"),
		"--key-b", filepath.Join(d, "b", "public.json"),
		"--artifact-a", filepath.Join(d, "a", "artifact"),
		"--artifact-b", filepath.Join(d, "b", "artifact"),
		"--require-files",
		"--expect-source", rev,
		"--expect-recipe-file", filepath.Join(d, "recipe.txt"),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return makeBinaryErr("speculum_timeout", base, nil)
	}
	rc := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			rc = exitErr.ExitCode()
		} else {
			return makeBinaryErr("speculum_exec_error", base, nil)
		}
	}
	return verifySpeculumReport(rc, stdout.String(), rev, rsha, asha, asz, bsha, bsz, base)
}

func makeBuildsReport(status, verdict, summary string, binaries map[string]map[string]any) map[string]any {
	verifiedCount := 0
	for _, b := range binaries {
		if v, _ := asString(b["verdict"]); v == "reproduced" {
			verifiedCount++
		}
	}
	return map[string]any{
		"schema":  ReportSchema,
		"project": "speculum",
		"status":  status,
		"summary": summary,
		"result": map[string]any{
			"schema":         "speculum/release-repro-check/v1",
			"verdict":        verdict,
			"verified_count": verifiedCount,
			"total_count":    len(Binaries),
			"binaries":       binaries,
		},
	}
}

// EvaluateBuilds checks all three release binaries via Speculum and returns (report, exitCode).
func EvaluateBuilds(speculumArg, root string) (map[string]any, int) {
	resolvedSpeculum := speculumArg
	if !strings.ContainsRune(speculumArg, os.PathSeparator) && !strings.ContainsRune(speculumArg, '/') {
		if found, err := exec.LookPath(speculumArg); err == nil {
			resolvedSpeculum = found
		} else {
			resolvedSpeculum = ""
		}
	}
	if resolvedSpeculum == "" {
		bins := make(map[string]map[string]any, len(Binaries))
		for _, n := range Binaries {
			bins[n] = map[string]any{"status": "error", "verdict": "missing", "reason_codes": []string{"speculum_missing"}}
		}
		return makeBuildsReport("error", "missing", "Speculum binary not found; cannot verify release builds.", bins), ExitMissing
	}
	specInfo, err := os.Stat(resolvedSpeculum)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			bins := make(map[string]map[string]any, len(Binaries))
			for _, n := range Binaries {
				bins[n] = map[string]any{"status": "error", "verdict": "missing", "reason_codes": []string{"speculum_missing"}}
			}
			return makeBuildsReport("error", "missing", "Speculum binary not found; cannot verify release builds.", bins), ExitMissing
		}
		bins := make(map[string]map[string]any, len(Binaries))
		for _, n := range Binaries {
			bins[n] = makeBinaryErr("speculum_unexecutable", nil, nil)
		}
		return makeBuildsReport("error", "unverifiable", "Speculum path is not an executable regular file.", bins), ExitError
	}
	if !specInfo.Mode().IsRegular() || specInfo.Mode().Perm()&0o111 == 0 {
		bins := make(map[string]map[string]any, len(Binaries))
		for _, n := range Binaries {
			bins[n] = makeBinaryErr("speculum_unexecutable", nil, nil)
		}
		return makeBuildsReport("error", "unverifiable", "Speculum path is not an executable regular file.", bins), ExitError
	}

	rootInfo, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			bins := make(map[string]map[string]any, len(Binaries))
			for _, n := range Binaries {
				bins[n] = map[string]any{
					"status":        "error",
					"verdict":       "missing",
					"missing_files": append([]string(nil), RequiredBuildFiles...),
					"reason_codes":  []string{"missing_data"},
				}
			}
			return makeBuildsReport("error", "missing", "Build root directory not found; 0/3 binaries verified.", bins), ExitMissing
		}
		bins := make(map[string]map[string]any, len(Binaries))
		for _, n := range Binaries {
			bins[n] = makeBinaryErr("invalid_root", nil, nil)
		}
		return makeBuildsReport("error", "unverifiable", "Build root path is not a directory.", bins), ExitError
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		bins := make(map[string]map[string]any, len(Binaries))
		for _, n := range Binaries {
			bins[n] = makeBinaryErr("invalid_root", nil, nil)
		}
		return makeBuildsReport("error", "unverifiable", "Build root path is not a directory.", bins), ExitError
	}

	absSpeculum, err := filepath.Abs(resolvedSpeculum)
	if err == nil {
		if eval, eerr := filepath.EvalSymlinks(absSpeculum); eerr == nil {
			absSpeculum = eval
		}
	} else {
		absSpeculum = resolvedSpeculum
	}

	bins := make(map[string]map[string]any, len(Binaries))
	var okN, missN, misN, unvN uint64
	for _, n := range Binaries {
		b := verifyBinary(absSpeculum, root, n)
		bins[n] = b
		switch v, _ := asString(b["verdict"]); v {
		case "reproduced":
			okN++
		case "missing":
			missN++
		case "signed_mismatch":
			misN++
		default:
			unvN++
		}
	}

	aggIn := DefaultAggregateBuildsVerdictInput()
	aggIn.TotalCount = uint64(len(Binaries))
	aggIn.ReproducedCount = okN
	aggIn.MissingCount = missN
	aggIn.MismatchCount = misN
	aggIn.UnverifiableCount = unvN

	agg, err := AggregateBuildsVerdict(aggIn)
	if err != nil {
		return makeBuildsReport("error", "unverifiable", "Build verification policy error.", bins), ExitError
	}
	exitCode, _ := strconv.Atoi(agg.ExitCode)

	if agg.Verdict == "reproduced" {
		digs := make([]string, 0, len(Binaries))
		for _, n := range Binaries {
			sha, _ := asString(bins[n]["artifact_sha256"])
			if len(sha) > 12 {
				sha = sha[:12]
			}
			digs = append(digs, fmt.Sprintf("%s=%s", n, sha))
		}
		summary := fmt.Sprintf("Verified two signed, byte-identical builds for each of three commands (%s).", strings.Join(digs, ", "))
		return makeBuildsReport(agg.Status, agg.Verdict, summary, bins), exitCode
	}

	var parts []string
	if missN > 0 {
		parts = append(parts, fmt.Sprintf("%d missing", missN))
	}
	if misN > 0 {
		parts = append(parts, fmt.Sprintf("%d signed_mismatch", misN))
	}
	if unvN > 0 {
		parts = append(parts, fmt.Sprintf("%d unverifiable", unvN))
	}
	var summary string
	if agg.Verdict == "signed_mismatch" {
		summary = fmt.Sprintf("Signed build mismatch detected: %d/3 reproduced (%s).", okN, strings.Join(parts, ", "))
	} else {
		summary = fmt.Sprintf("Build verification failed: %d/3 reproduced (%s).", okN, strings.Join(parts, ", "))
	}
	return makeBuildsReport(agg.Status, agg.Verdict, summary, bins), exitCode
}

func writeCompareReport(outPath string, report map[string]any) error {
	if info, err := os.Lstat(outPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("refusing symlink or non-regular output path")
		}
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	encoded, err := marshalPrettyJSON(report)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(outPath), ".compare_builds.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		cleanup()
		return err
	}
	return nil
}

func resolvePathLoose(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	// The path may not exist yet, so resolve its nearest existing parent.
	for dir, rest := abs, ""; ; {
		if eval, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(eval, rest)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return abs
		}
		dir, rest = parent, filepath.Join(filepath.Base(dir), rest)
	}
}

func isPathWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// RunCompareBuildsCLI implements the compare_builds CLI entrypoint.
func RunCompareBuildsCLI(args []string, stdout, stderr io.Writer) int {
	var speculumArg, rootArg, outArg string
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
		if v, ok := takeVal("--speculum"); ok {
			speculumArg = v
		} else if v, ok := takeVal("-speculum"); ok {
			speculumArg = v
		} else if v, ok := takeVal("--root"); ok {
			rootArg = v
		} else if v, ok := takeVal("-root"); ok {
			rootArg = v
		} else if v, ok := takeVal("--out"); ok {
			outArg = v
		} else if v, ok := takeVal("-out"); ok {
			outArg = v
		} else if arg == "-h" || arg == "--help" {
			fmt.Fprintln(stderr, "Usage: compare_builds --speculum PATH --root DIR --out FILE")
			return 2
		} else {
			fmt.Fprintf(stderr, "error: unexpected argument %q\n", arg)
			return ExitError
		}
	}
	if strings.TrimSpace(speculumArg) == "" || strings.TrimSpace(rootArg) == "" || strings.TrimSpace(outArg) == "" {
		fmt.Fprintln(stderr, "error: --speculum, --root, and --out must be non-empty")
		return ExitError
	}
	rootResolved := resolvePathLoose(rootArg)
	outResolved := resolvePathLoose(outArg)
	specResolved := resolvePathLoose(speculumArg)
	if outResolved == specResolved || isPathWithin(rootResolved, outResolved) {
		fmt.Fprintln(stderr, "Choose a report path outside the build tree and separate from the executable.")
		return ExitError
	}
	report, code := EvaluateBuilds(speculumArg, rootArg)
	if err := writeCompareReport(outArg, report); err != nil {
		fmt.Fprintln(stderr, "error: failed to write output report")
		return ExitError
	}
	encoded, err := marshalPrettyJSON(report)
	if err != nil {
		fmt.Fprintln(stderr, "error: failed to encode report")
		return ExitError
	}
	_, _ = stdout.Write(encoded)
	return code
}
