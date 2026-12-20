package release

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHelperProcess runs fake speculum or fake vestigium binaries in pure Go when
// invoked via wrapper scripts during tests.
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("GO_RELEASE_HELPER")
	if mode == "" {
		return
	}
	idx := -1
	for i, a := range os.Args {
		if a == "--" {
			idx = i + 1
			break
		}
	}
	if idx < 0 || idx > len(os.Args) {
		os.Exit(2)
	}
	args := os.Args[idx:]
	switch mode {
	case "fake-speculum":
		os.Exit(runFakeSpeculum(args))
	case "fake-vestigium-broken":
		os.Exit(runFakeVestigiumBroken(args))
	case "fake-vestigium-full":
		os.Exit(runFakeVestigiumFull(args))
	default:
		os.Exit(2)
	}
}

func makeHelperBinary(t *testing.T, dir, name, mode string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(dir, name)
	escapedExe := strings.ReplaceAll(exe, "'", "'\"'\"'")
	script := fmt.Sprintf("#!/bin/sh\nexec env GO_RELEASE_HELPER=%s '%s' -test.run='^TestHelperProcess$' -- \"$@\"\n", mode, escapedExe)
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return scriptPath
}

func runFakeSpeculum(args []string) int {
	if len(args) == 0 || args[0] != "compare" {
		return 1
	}
	flags := map[string]string{}
	requireFiles := false
	for i := 1; i < len(args); {
		k := args[i]
		if k == "--require-files" {
			requireFiles = true
			i++
		} else if i+1 < len(args) {
			flags[k] = args[i+1]
			i += 2
		} else {
			return 1
		}
	}
	if !requireFiles || flags["--expect-source"] == "" || flags["--expect-recipe-file"] == "" {
		return 1
	}
	readJSON := func(p string) map[string]any {
		raw, err := os.ReadFile(p)
		if err != nil {
			os.Exit(1)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			os.Exit(1)
		}
		return m
	}
	readHash := func(p string) (string, int, []byte) {
		b, err := os.ReadFile(p)
		if err != nil {
			os.Exit(1)
		}
		return SHA256Bytes(b), len(b), b
	}
	rsha, _, _ := readHash(flags["--expect-recipe-file"])
	ka := readJSON(flags["--key-a"])
	kb := readJSON(flags["--key-b"])
	aa := readJSON(flags["--attestation-a"])
	ab := readJSON(flags["--attestation-b"])
	asha, asz, abytes := readHash(flags["--artifact-a"])
	bsha, bsz, bbytes := readHash(flags["--artifact-b"])
	rev := flags["--expect-source"]

	emit := func(v any, code int) int {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
		return code
	}
	fail := func(issues []map[string]any, distinct bool) int {
		detail, _ := issues[0]["detail"].(string)
		return emit(map[string]any{
			"schema":  "agent-report/v1",
			"project": "speculum",
			"status":  "error",
			"summary": "Unverifiable: " + detail,
			"result": map[string]any{
				"schema":                   "speculum/comparison-report/v1",
				"verdict":                  "unverifiable",
				"status":                   "error",
				"summary":                  "Unverifiable: " + detail,
				"distinct_signers":         distinct,
				"files_compared":           false,
				"expected_source_revision": rev,
				"expected_recipe_digest":   rsha,
				"attestation_a":            map[string]any{"verified": false},
				"attestation_b":            map[string]any{"verified": false},
				"issues":                   issues,
			},
		}, 1)
	}

	if ka["public_id"] == kb["public_id"] || ka["ed25519_sha256"] == kb["ed25519_sha256"] {
		return fail([]map[string]any{{"code": "same_signer", "detail": "same key at " + flags["--key-a"]}}, false)
	}
	for _, s := range []struct {
		side string
		att  map[string]any
		key  map[string]any
		path string
	}{
		{"a", aa, ka, flags["--attestation-a"]},
		{"b", ab, kb, flags["--attestation-b"]},
	} {
		if bad, _ := s.att["bad_sig"].(bool); bad || s.att["signer_id"] != s.key["public_id"] {
			return fail([]map[string]any{{"side": s.side, "code": "signature_invalid", "detail": "bad sig at " + s.path}}, true)
		}
		if s.att["source_revision"] != rev {
			return fail([]map[string]any{{"side": s.side, "code": "expected_source_mismatch", "detail": "wrong src at " + s.path}}, true)
		}
		if s.att["recipe_digest"] != rsha {
			return fail([]map[string]any{{"side": s.side, "code": "expected_recipe_mismatch", "detail": "wrong recipe at " + flags["--expect-recipe-file"]}}, true)
		}
	}
	if aa["artifact_sha256"] != asha || ab["artifact_sha256"] != bsha {
		return fail([]map[string]any{{"code": "artifact_file_mismatch", "detail": "local file mismatch " + flags["--artifact-a"]}}, true)
	}

	fchecks := []map[string]any{
		{"side": "a", "path": flags["--artifact-a"], "actual_sha256": asha, "actual_size": asz, "matches_attested": true},
		{"side": "b", "path": flags["--artifact-b"], "actual_sha256": bsha, "actual_size": bsz, "matches_attested": true},
	}

	if mode, ok := aa["rogue_mode"].(string); ok && mode != "" {
		aaOut := map[string]any{}
		for k, v := range aa {
			aaOut[k] = v
		}
		aaOut["verified"] = true
		if mode == "bool_size" {
			aaOut["artifact_size"] = true
		} else {
			aaOut["artifact_size"] = asz
		}
		if mode == "wrong_sha" {
			aaOut["artifact_sha256"] = strings.Repeat("0", 64)
		} else {
			aaOut["artifact_sha256"] = asha
		}
		abOut := map[string]any{}
		for k, v := range ab {
			abOut[k] = v
		}
		abOut["verified"] = true
		abOut["artifact_size"] = bsz
		return emit(map[string]any{
			"schema":  "agent-report/v1",
			"project": "speculum",
			"status":  "ok",
			"summary": "rogue",
			"result": map[string]any{
				"schema":                   "speculum/comparison-report/v1",
				"verdict":                  "reproduced",
				"status":                   "ok",
				"distinct_signers":         mode != "same_flag",
				"source_revision_match":    true,
				"recipe_digest_match":      true,
				"artifact_digest_match":    true,
				"files_compared":           mode != "no_files",
				"source_revision":          rev,
				"expected_source_revision": rev,
				"recipe_digest":            rsha,
				"expected_recipe_digest":   rsha,
				"attestation_a":            aaOut,
				"attestation_b":            abOut,
				"file_checks":              fchecks,
				"file_comparison": map[string]any{
					"path_a": flags["--artifact-a"], "path_b": flags["--artifact-b"],
					"byte_equal": true, "size_a": asz, "size_b": bsz, "sha256_a": asha, "sha256_b": bsha,
				},
			},
		}, 0)
	}

	aa["verified"] = true
	ab["verified"] = true
	if bytes.Equal(abytes, bbytes) {
		return emit(map[string]any{
			"schema":  "agent-report/v1",
			"project": "speculum",
			"status":  "ok",
			"summary": "ok",
			"result": map[string]any{
				"schema":                   "speculum/comparison-report/v1",
				"verdict":                  "reproduced",
				"status":                   "ok",
				"distinct_signers":         true,
				"source_revision_match":    true,
				"recipe_digest_match":      true,
				"artifact_digest_match":    true,
				"files_compared":           true,
				"source_revision":          rev,
				"expected_source_revision": rev,
				"recipe_digest":            rsha,
				"expected_recipe_digest":   rsha,
				"attestation_a":            aa,
				"attestation_b":            ab,
				"file_checks":              fchecks,
				"file_comparison": map[string]any{
					"path_a": flags["--artifact-a"], "path_b": flags["--artifact-b"],
					"byte_equal": true, "size_a": asz, "size_b": bsz, "sha256_a": asha, "sha256_b": bsha,
				},
			},
		}, 0)
	}

	off := min(len(abytes), len(bbytes))
	for i := 0; i < min(len(abytes), len(bbytes)); i++ {
		if abytes[i] != bbytes[i] {
			off = i
			break
		}
	}
	return emit(map[string]any{
		"schema":  "agent-report/v1",
		"project": "speculum",
		"status":  "attention",
		"summary": "mismatch",
		"result": map[string]any{
			"schema":                   "speculum/comparison-report/v1",
			"verdict":                  "signed_mismatch",
			"status":                   "attention",
			"distinct_signers":         true,
			"source_revision_match":    true,
			"recipe_digest_match":      true,
			"artifact_digest_match":    false,
			"files_compared":           true,
			"source_revision":          rev,
			"expected_source_revision": rev,
			"recipe_digest":            rsha,
			"expected_recipe_digest":   rsha,
			"attestation_a":            aa,
			"attestation_b":            ab,
			"file_checks":              fchecks,
			"file_comparison": map[string]any{
				"path_a": flags["--artifact-a"], "path_b": flags["--artifact-b"],
				"byte_equal": false, "size_a": asz, "size_b": bsz, "sha256_a": asha, "sha256_b": bsha,
				"first_diff_offset": off,
			},
			"signed_mismatch": map[string]any{
				"source_revision": rev, "recipe_digest": rsha,
				"artifact_sha256_a": asha, "artifact_size_a": asz,
				"artifact_sha256_b": bsha, "artifact_size_b": bsz,
				"signer_id_a": aa["signer_id"], "signer_id_b": ab["signer_id"],
				"first_diff_offset": off,
			},
		},
	}, 2)
}

type compareFixture struct {
	t        *testing.T
	base     string
	speculum string
	root     string
	out      string
}

func newCompareFixture(t *testing.T) *compareFixture {
	t.Helper()
	base, err := os.MkdirTemp("", "secret_private_repro_*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	f := &compareFixture{
		t:        t,
		base:     base,
		speculum: makeHelperBinary(t, base, "fake-speculum", "fake-speculum"),
		root:     filepath.Join(base, "builds"),
		out:      filepath.Join(base, "out", "report.json"),
	}
	for idx, name := range Binaries {
		f.writeBinary(name, fmt.Sprintf("git:rev-%s-%d", name, idx), fmt.Sprintf("go build ./cmd/%s\n", name), []byte("ELF-"+name+"-bytes"), []byte("ELF-"+name+"-bytes"), nil)
	}
	return f
}

func (f *compareFixture) writeBinary(name, rev, recipe string, bytesA, bytesB []byte, extraA map[string]any) {
	f.t.Helper()
	d := filepath.Join(f.root, name)
	for _, sub := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(d, sub), 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d, "revision.txt"), []byte(rev+"\n"), 0o644); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "recipe.txt"), []byte(recipe), 0o644); err != nil {
		f.t.Fatal(err)
	}
	rsha := SHA256Bytes([]byte(recipe))
	for _, s := range []struct {
		side string
		data []byte
		tag  string
	}{{"a", bytesA, "1"}, {"b", bytesB, "2"}} {
		if err := os.WriteFile(filepath.Join(d, s.side, "artifact"), s.data, 0o644); err != nil {
			f.t.Fatal(err)
		}
		ed := SHA256Bytes([]byte(fmt.Sprintf("%s-%s-ed", name, s.side)))
		sid := SHA256Bytes([]byte(fmt.Sprintf("%s-%s-id", name, s.side)))
		key := map[string]any{
			"schema":         "speculum/public-key/v1",
			"public_id":      sid,
			"ed25519_sha256": ed,
			"public":         map[string]any{"signing_key": fmt.Sprintf("sk-%s-%s", name, s.tag)},
		}
		att := map[string]any{
			"signer_id":             sid,
			"signer_ed25519_sha256": ed,
			"artifact_sha256":       SHA256Bytes(s.data),
			"artifact_size":         len(s.data),
			"source_revision":       rev,
			"recipe_digest":         rsha,
		}
		if s.side == "a" && extraA != nil {
			for k, v := range extraA {
				att[k] = v
			}
		}
		kb, _ := json.Marshal(key)
		ab, _ := json.Marshal(att)
		if err := os.WriteFile(filepath.Join(d, s.side, "public.json"), kb, 0o644); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, s.side, "attestation.json"), ab, 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *compareFixture) runCLI(speculum, root, out string) (int, map[string]any, string) {
	f.t.Helper()
	if speculum == "" {
		speculum = f.speculum
	}
	if root == "" {
		root = f.root
	}
	if out == "" {
		out = f.out
	}
	var stdout, stderr bytes.Buffer
	rc := RunCompareBuildsCLI([]string{"--speculum", speculum, "--root", root, "--out", out}, &stdout, &stderr)
	rawBytes, err := os.ReadFile(out)
	if err != nil {
		return rc, nil, ""
	}
	raw := string(rawBytes)
	rep, err := ParseStrictJSONObject(rawBytes, "report.json")
	if err != nil {
		f.t.Fatalf("output report invalid JSON: %v", err)
	}
	return rc, rep, raw
}

func (f *compareFixture) assertLegatusAndNoPrivatePaths(rep map[string]any, raw string) {
	f.t.Helper()
	if len(rep) != 5 {
		f.t.Fatalf("unexpected top-level keys: %v", rep)
	}
	if rep["schema"] != ReportSchema || rep["project"] != "speculum" {
		f.t.Fatalf("bad envelope: %v", rep)
	}
	status, _ := rep["status"].(string)
	if status != "ok" && status != "attention" && status != "error" {
		f.t.Fatalf("bad status: %q", status)
	}
	summary, _ := rep["summary"].(string)
	if strings.TrimSpace(summary) == "" {
		f.t.Fatal("empty summary")
	}
	if _, ok := rep["result"].(map[string]any); !ok {
		f.t.Fatal("result not an object")
	}
	for _, leak := range []string{f.base, filepath.Base(f.base), "/Users/", "/private/", "/tmp/", "/home/"} {
		if strings.Contains(raw, leak) {
			f.t.Fatalf("leaked private path fragment %q in report:\n%s", leak, raw)
		}
	}
}

func TestCompareAllThreeReproducedOK(t *testing.T) {
	f := newCompareFixture(t)
	rc, rep, raw := f.runCLI("", "", "")
	if rc != ExitOK {
		t.Fatalf("rc=%d, want %d", rc, ExitOK)
	}
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	res := rep["result"].(map[string]any)
	if rep["status"] != "ok" || res["verdict"] != "reproduced" || !eqInt(res["verified_count"], 3) {
		t.Fatalf("unexpected result: %v", res)
	}
	bins := res["binaries"].(map[string]any)
	for _, name := range Binaries {
		b := bins[name].(map[string]any)
		wantSHA := SHA256Bytes([]byte("ELF-" + name + "-bytes"))
		if b["status"] != "ok" || b["verdict"] != "reproduced" || b["artifact_sha256"] != wantSHA {
			t.Fatalf("unexpected binary %s: %v", name, b)
		}
		if b["distinct_signers"] != true || b["files_compared"] != true {
			t.Fatalf("expected distinct_signers & files_compared true for %s", name)
		}
	}
}

func TestCompareMissingFileDistinguishedFromMismatch(t *testing.T) {
	f := newCompareFixture(t)
	if err := os.Remove(filepath.Join(f.root, "comlink", "b", "attestation.json")); err != nil {
		t.Fatal(err)
	}
	rc, rep, raw := f.runCLI("", "", "")
	if rc != ExitMissing || rc == ExitMismatch {
		t.Fatalf("rc=%d, want %d", rc, ExitMissing)
	}
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	res := rep["result"].(map[string]any)
	if rep["status"] != "error" || res["verdict"] != "missing" {
		t.Fatalf("unexpected status/verdict: %v %v", rep["status"], res["verdict"])
	}
	b := res["binaries"].(map[string]any)["comlink"].(map[string]any)
	mf, _ := toStringSlice(b["missing_files"])
	if b["verdict"] != "missing" || len(mf) != 1 || mf[0] != "b/attestation.json" {
		t.Fatalf("unexpected missing binary: %v", b)
	}
}

func TestCompareSignedMismatchDistinguishedFromMissing(t *testing.T) {
	f := newCompareFixture(t)
	f.writeBinary("comlink", "git:rev-comlink-1", "go build ./cmd/comlink\n", []byte("ELF-comlink-A"), []byte("ELF-comlink-B"), nil)
	rc, rep, raw := f.runCLI("", "", "")
	if rc != ExitMismatch || rc == ExitMissing {
		t.Fatalf("rc=%d, want %d", rc, ExitMismatch)
	}
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	res := rep["result"].(map[string]any)
	if rep["status"] != "attention" || res["verdict"] != "signed_mismatch" {
		t.Fatalf("unexpected status/verdict: %v %v", rep["status"], res["verdict"])
	}
	b := res["binaries"].(map[string]any)["comlink"].(map[string]any)
	if b["status"] != "attention" || b["verdict"] != "signed_mismatch" || !eqInt(b["first_diff_offset"], 12) {
		t.Fatalf("unexpected binary mismatch: %v", b)
	}
	if b["artifact_sha256_a"] == b["artifact_sha256_b"] {
		t.Fatal("expected distinct artifact hashes")
	}
}

func TestCompareSameKeyRejected(t *testing.T) {
	f := newCompareFixture(t)
	keyA, err := os.ReadFile(filepath.Join(f.root, "nex", "a", "public.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "nex", "b", "public.json"), keyA, 0o644); err != nil {
		t.Fatal(err)
	}
	rc, rep, raw := f.runCLI("", "", "")
	if rc != ExitError {
		t.Fatalf("rc=%d, want %d", rc, ExitError)
	}
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	codes, _ := toStringSlice(rep["result"].(map[string]any)["binaries"].(map[string]any)["nex"].(map[string]any)["reason_codes"])
	if len(codes) != 1 || codes[0] != "same_signer" {
		t.Fatalf("codes=%v, want [same_signer]", codes)
	}

	// Same signing_key with different wrapper/public_id must also be rejected.
	var kb map[string]any
	_ = json.Unmarshal(keyA, &kb)
	kb["public_id"] = "different-id"
	kb["ed25519_sha256"] = strings.Repeat("1", 64)
	kbBytes, _ := json.Marshal(kb)
	if err := os.WriteFile(filepath.Join(f.root, "nex", "b", "public.json"), kbBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	rc2, rep2, raw2 := f.runCLI("", "", "")
	if rc2 != ExitError {
		t.Fatalf("rc2=%d, want %d", rc2, ExitError)
	}
	f.assertLegatusAndNoPrivatePaths(rep2, raw2)
	codes2, _ := toStringSlice(rep2["result"].(map[string]any)["binaries"].(map[string]any)["nex"].(map[string]any)["reason_codes"])
	if len(codes2) != 1 || codes2[0] != "same_signer" {
		t.Fatalf("codes2=%v, want [same_signer]", codes2)
	}
}

func TestCompareEmptyAndInvalidRevisionAndRecipeRejected(t *testing.T) {
	f := newCompareFixture(t)
	revPath := filepath.Join(f.root, "nex", "revision.txt")
	recPath := filepath.Join(f.root, "nex", "recipe.txt")

	_ = os.WriteFile(revPath, []byte("   \n"), 0o644)
	rc, rep, raw := f.runCLI("", "", "")
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	codes, _ := toStringSlice(rep["result"].(map[string]any)["binaries"].(map[string]any)["nex"].(map[string]any)["reason_codes"])
	if rc != ExitError || len(codes) != 1 || codes[0] != "empty_revision" {
		t.Fatalf("rc=%d codes=%v", rc, codes)
	}

	_ = os.WriteFile(revPath, []byte("line1\nline2\n"), 0o644)
	rc, rep, _ = f.runCLI("", "", "")
	codes, _ = toStringSlice(rep["result"].(map[string]any)["binaries"].(map[string]any)["nex"].(map[string]any)["reason_codes"])
	if rc != ExitError || len(codes) != 1 || codes[0] != "invalid_revision" {
		t.Fatalf("rc=%d codes=%v", rc, codes)
	}

	_ = os.WriteFile(revPath, []byte("git:rev-nex-0\n"), 0o644)
	_ = os.WriteFile(recPath, []byte(" \n"), 0o644)
	rc, rep, _ = f.runCLI("", "", "")
	codes, _ = toStringSlice(rep["result"].(map[string]any)["binaries"].(map[string]any)["nex"].(map[string]any)["reason_codes"])
	if rc != ExitError || len(codes) != 1 || codes[0] != "empty_recipe" {
		t.Fatalf("rc=%d codes=%v", rc, codes)
	}
}

func TestCompareVerificationFailuresAndFalsePassGuards(t *testing.T) {
	f := newCompareFixture(t)
	attPath := filepath.Join(f.root, "dag-ctl", "a", "attestation.json")
	attBytes, _ := os.ReadFile(attPath)
	var att map[string]any
	_ = json.Unmarshal(attBytes, &att)
	att["bad_sig"] = true
	attBytes, _ = json.Marshal(att)
	_ = os.WriteFile(attPath, attBytes, 0o644)

	rc, rep, raw := f.runCLI("", "", "")
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	codes, _ := toStringSlice(rep["result"].(map[string]any)["binaries"].(map[string]any)["dag-ctl"].(map[string]any)["reason_codes"])
	if rc != ExitError || len(codes) != 1 || codes[0] != "signature_invalid" {
		t.Fatalf("rc=%d codes=%v", rc, codes)
	}

	// Local artifact tampered after attestation
	f.writeBinary("dag-ctl", "git:rev-dag-ctl-2", "go build ./cmd/dag-ctl\n", []byte("ELF-dag-ctl-bytes"), []byte("ELF-dag-ctl-bytes"), nil)
	_ = os.WriteFile(filepath.Join(f.root, "dag-ctl", "b", "artifact"), []byte("TAMPERED"), 0o644)
	rc, rep, raw = f.runCLI("", "", "")
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	codes, _ = toStringSlice(rep["result"].(map[string]any)["binaries"].(map[string]any)["dag-ctl"].(map[string]any)["reason_codes"])
	if rc != ExitError || len(codes) != 1 || codes[0] != "artifact_file_mismatch" {
		t.Fatalf("rc=%d codes=%v", rc, codes)
	}

	// Rogue speculum attempting false pass
	for _, mode := range []string{"wrong_sha", "no_files", "bool_size", "same_flag"} {
		f.writeBinary("dag-ctl", "git:rev-dag-ctl-2", "go build ./cmd/dag-ctl\n", []byte("X"), []byte("X"), map[string]any{"rogue_mode": mode})
		rc, rep, raw = f.runCLI("", "", "")
		if rc != ExitError || rep["status"] != "error" {
			t.Fatalf("false pass for rogue mode %s: rc=%d status=%v", mode, rc, rep["status"])
		}
		f.assertLegatusAndNoPrivatePaths(rep, raw)
	}
}

func TestCompareSymlinksRejected(t *testing.T) {
	f := newCompareFixture(t)
	art := filepath.Join(f.root, "nex", "a", "artifact")
	real := filepath.Join(f.base, "outside_artifact")
	orig, _ := os.ReadFile(art)
	_ = os.WriteFile(real, orig, 0o644)
	_ = os.Remove(art)
	if err := os.Symlink(real, art); err != nil {
		t.Fatal(err)
	}

	rc, rep, raw := f.runCLI("", "", "")
	f.assertLegatusAndNoPrivatePaths(rep, raw)
	codes, _ := toStringSlice(rep["result"].(map[string]any)["binaries"].(map[string]any)["nex"].(map[string]any)["reason_codes"])
	if rc != ExitError || len(codes) != 1 || codes[0] != "unsafe_file" {
		t.Fatalf("rc=%d codes=%v", rc, codes)
	}

	// Symlink --out must be refused without touching target
	target := filepath.Join(f.base, "untouched.txt")
	_ = os.WriteFile(target, []byte("KEEP"), 0o644)
	symOut := filepath.Join(f.base, "sym_out.json")
	if err := os.Symlink(target, symOut); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	rc2 := RunCompareBuildsCLI([]string{"--speculum", f.speculum, "--root", f.root, "--out", symOut}, &stdout, &stderr)
	if rc2 != ExitError {
		t.Fatalf("rc2=%d, want %d", rc2, ExitError)
	}
	kept, _ := os.ReadFile(target)
	if string(kept) != "KEEP" {
		t.Fatalf("symlink target modified: %q", string(kept))
	}
}

func TestCompareMissingRootAndMissingSpeculum(t *testing.T) {
	f := newCompareFixture(t)
	rc, rep, raw := f.runCLI("", filepath.Join(f.base, "no-such-dir"), "")
	if rc != ExitMissing || rep["result"].(map[string]any)["verdict"] != "missing" {
		t.Fatalf("missing root: rc=%d rep=%v", rc, rep)
	}
	f.assertLegatusAndNoPrivatePaths(rep, raw)

	rc2, rep2, raw2 := f.runCLI(filepath.Join(f.base, "no-such-speculum"), "", "")
	if rc2 != ExitMissing || rep2["result"].(map[string]any)["verdict"] != "missing" {
		t.Fatalf("missing speculum: rc=%d rep=%v", rc2, rep2)
	}
	f.assertLegatusAndNoPrivatePaths(rep2, raw2)
}

func TestCompareCLIRefusesUnsafeOutPathsAndEmptyFlags(t *testing.T) {
	f := newCompareFixture(t)
	var out, errBuf bytes.Buffer
	if rc := RunCompareBuildsCLI([]string{"--speculum", f.speculum, "--root", f.root, "--out", filepath.Join(f.root, "inside.json")}, &out, &errBuf); rc != ExitError {
		t.Fatalf("expected ExitError for --out inside --root, got %d", rc)
	}
	if rc := RunCompareBuildsCLI([]string{"--speculum", f.speculum, "--root", f.root, "--out", f.speculum}, &out, &errBuf); rc != ExitError {
		t.Fatalf("expected ExitError for --out == --speculum, got %d", rc)
	}
	if rc := RunCompareBuildsCLI([]string{"--speculum", " ", "--root", f.root, "--out", f.out}, &out, &errBuf); rc != ExitError {
		t.Fatalf("expected ExitError for blank --speculum, got %d", rc)
	}
}
