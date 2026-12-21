package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var sampleSHAs = map[string]string{
	"nexum":   strings.Repeat("1", 40),
	"comlink": strings.Repeat("2", 40),
	"nectere": strings.Repeat("3", 40),
}

func makeSampleReport(project, status, schema, summary string, result any) map[string]any {
	if status == "" {
		status = "ok"
	}
	if schema == "" {
		schema = ReportSchema
	}
	if summary == "" {
		summary = project + " verification passed"
	}
	if result == nil {
		result = map[string]any{"verified": true}
	}
	return map[string]any{
		"schema":  schema,
		"project": project,
		"status":  status,
		"summary": summary,
		"result":  result,
	}
}

func populateValidEvidence(t *testing.T, evidenceDir string) {
	t.Helper()
	if err := os.MkdirAll(evidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for project, sha := range sampleSHAs {
		if err := os.WriteFile(filepath.Join(evidenceDir, project+".sha"), []byte(sha+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, project := range ReportProjects {
		rep := makeSampleReport(project, "ok", ReportSchema, "", nil)
		if sha, isSrc := sampleSHAs[project]; isSrc {
			rep["result"] = map[string]any{
				"source_revision":    sha,
				"nexum_revision":     sampleSHAs["nexum"],
				"test_exit":          0,
				"vet_exit":           0,
				"race":               true,
				"tested_packages":    1,
				"test_log_sha256":    strings.Repeat("a", 64),
				"adapter_exit":       0,
				"adapter_tests":      1,
				"adapter_log_sha256": strings.Repeat("b", 64),
				"handoff_exit":       0,
				"handoff_log_sha256": strings.Repeat("c", 64),
			}
		} else if project == "fabrica" {
			rep["result"] = map[string]any{
				"metrics": map[string]any{
					"granted":             4,
					"events_processed":    4,
					"overcommit_detected": false,
				},
			}
		} else {
			builds := map[string]any{}
			for _, pair := range [][2]string{{"nex", "nexum"}, {"comlink", "comlink"}, {"dag-ctl", "nectere"}} {
				builds[pair[0]] = map[string]any{
					"source_revision":   sampleSHAs[pair[1]],
					"nexum_revision":    sampleSHAs["nexum"],
					"verdict":           "reproduced",
					"files_compared":    true,
					"distinct_signers":  true,
					"artifact_sha256":   strings.Repeat("a", 64),
					"artifact_sha256_a": strings.Repeat("a", 64),
					"artifact_sha256_b": strings.Repeat("a", 64),
				}
			}
			rep["result"] = map[string]any{"verdict": "reproduced", "binaries": builds}
		}
		b, err := marshalPrettyJSON(rep)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(evidenceDir, project+".json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadGitSHARejectsMalformedValues(t *testing.T) {
	badPayloads := [][]byte{
		{},
		[]byte("   \n"),
		[]byte("1111111\n"),
		[]byte(strings.Repeat("1", 39) + "\n"),
		[]byte(strings.Repeat("1", 41) + "\n"),
		[]byte(strings.Repeat("1", 64) + "\n"),
		[]byte(strings.Repeat("g", 40) + "\n"),
		[]byte(" " + strings.Repeat("1", 40) + "\n"),
		[]byte(strings.Repeat("1", 40) + " \n"),
		[]byte(strings.Repeat("1", 40) + "\n" + strings.Repeat("2", 40) + "\n"),
		[]byte(strings.Repeat("1", 40) + "\n\n"),
		append([]byte{0xff, 0xfe}, []byte(strings.Repeat("1", 38))...),
	}
	for idx, payload := range badPayloads {
		t.Run(strconv.Itoa(idx), func(t *testing.T) {
			evDir := filepath.Join(t.TempDir(), "evidence")
			populateValidEvidence(t, evDir)
			_ = os.WriteFile(filepath.Join(evDir, "nexum.sha"), payload, 0o644)
			_, err := LoadEvidenceBundle(evDir)
			var ge *GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected GateError for payload %q, got %v", payload, err)
			}
		})
	}
}

func TestLoadGitSHAAcceptsUppercaseAndCRLF(t *testing.T) {
	evDir := filepath.Join(t.TempDir(), "evidence")
	populateValidEvidence(t, evDir)
	upper := strings.Repeat("A1B2C3D4E5", 4)
	_ = os.WriteFile(filepath.Join(evDir, "nexum.sha"), []byte(upper+"\r\n"), 0o644)
	pin, _, err := LoadGitSHAFile(evDir, "nexum")
	if err != nil {
		t.Fatal(err)
	}
	if pin != strings.ToLower(upper) {
		t.Fatalf("pin=%s, want %s", pin, strings.ToLower(upper))
	}
}

func TestLoadAgentReportRejectsInvalidEnvelopes(t *testing.T) {
	mustJSON := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	cases := []struct {
		name string
		raw  string
	}{
		{"status_attention", mustJSON(makeSampleReport("speculum", "attention", ReportSchema, "", nil))},
		{"status_error", mustJSON(makeSampleReport("speculum", "error", ReportSchema, "", nil))},
		{"status_uppercase", mustJSON(makeSampleReport("speculum", "OK", ReportSchema, "", nil))},
		{"project_mismatch", mustJSON(makeSampleReport("nexum", "ok", ReportSchema, "", nil))},
		{"wrong_schema", mustJSON(makeSampleReport("speculum", "ok", "agent-report/v2", "", nil))},
		{"empty_summary", mustJSON(makeSampleReport("speculum", "ok", ReportSchema, "   ", nil))},
		{"result_not_object", mustJSON(makeSampleReport("speculum", "ok", ReportSchema, "", []string{"list"}))},
		{"result_null", `{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"x","result":null}`},
		{"top_level_array", `[{}]`},
		{"malformed_json", `{"schema": "agent-report/v1",`},
		{"nan_constant", `{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"x","result":{"n":NaN}}`},
		{"duplicate_key_smuggling", `{"schema":"agent-report/v1","project":"speculum","status":"error","status":"ok","summary":"x","result":{}}`},
		{"case_variant_envelope_key", `{"schema":"agent-report/v1","project":"speculum","Status":"error","status":"ok","summary":"x","result":{}}`},
		{"unpaired_surrogate", `{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"bad \ud800","result":{}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evDir := filepath.Join(t.TempDir(), "evidence")
			populateValidEvidence(t, evDir)
			_ = os.WriteFile(filepath.Join(evDir, "speculum.json"), []byte(tc.raw), 0o644)
			_, err := LoadEvidenceBundle(evDir)
			var ge *GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected GateError for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestMismatchedOrIncompleteSuccessIsRefused(t *testing.T) {
	cases := []struct {
		project string
		keys    []string
		value   any
	}{
		{"nectere", []string{"nexum_revision"}, strings.Repeat("f", 40)},
		{"nexum", []string{"source_revision"}, strings.Repeat("b", 40)},
		{"comlink", []string{"adapter_exit"}, 1},
		{"nectere", []string{"handoff_exit"}, 1},
		{"nectere", []string{"handoff_log_sha256"}, "bad"},
		{"comlink", []string{"adapter_log_sha256"}, "bad"},
		{"comlink", []string{"test_exit"}, false},
		{"fabrica", []string{"metrics", "granted"}, 3},
		{"speculum", []string{"binaries", "dag-ctl", "nexum_revision"}, strings.Repeat("0", 40)},
		{"speculum", []string{"binaries", "comlink", "source_revision"}, strings.Repeat("0", 40)},
		{"speculum", []string{"binaries", "nex", "artifact_sha256_a"}, strings.Repeat("0", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.project+"_"+strings.Join(tc.keys, "_"), func(t *testing.T) {
			evDir := filepath.Join(t.TempDir(), "evidence")
			populateValidEvidence(t, evDir)
			p := filepath.Join(evDir, tc.project+".json")
			raw, _ := os.ReadFile(p)
			var doc map[string]any
			_ = json.Unmarshal(raw, &doc)
			target := doc["result"].(map[string]any)
			for _, k := range tc.keys[:len(tc.keys)-1] {
				target = target[k].(map[string]any)
			}
			target[tc.keys[len(tc.keys)-1]] = tc.value
			out, _ := json.Marshal(doc)
			_ = os.WriteFile(p, out, 0o644)
			_, err := LoadEvidenceBundle(evDir)
			var ge *GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected GateError, got %v", err)
			}
		})
	}
}

func TestMissingRequiredFileFails(t *testing.T) {
	var required []string
	for _, p := range SourceProjects {
		required = append(required, p+".sha")
	}
	for _, p := range ReportProjects {
		required = append(required, p+".json")
	}
	for _, filename := range required {
		t.Run(filename, func(t *testing.T) {
			evDir := filepath.Join(t.TempDir(), "evidence")
			populateValidEvidence(t, evDir)
			_ = os.Remove(filepath.Join(evDir, filename))
			_, err := LoadEvidenceBundle(evDir)
			var ge *GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected GateError for missing %s, got %v", filename, err)
			}
		})
	}
}

// Pure-Go broken fake vestigium (never invalidates dependents).
func runFakeVestigiumBroken(args []string) int {
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	emit := func(v any) int {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
		return 0
	}
	switch cmd {
	case "add":
		id, sha := "", ""
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "-id" {
				id = args[i+1]
			} else if args[i] == "-sha256" {
				sha = args[i+1]
			}
		}
		return emit(map[string]any{"id": id, "evidence_sha256": sha, "revision": 1, "stale": false})
	case "stale":
		return emit(map[string]any{"total_claims": 9, "stale_count": 0, "revalidation_queue": []any{}})
	default:
		return emit(map[string]any{})
	}
}

// Pure-Go in-memory/file-backed Vestigium simulator for full end-to-end tests without external binaries.
type fakeVestigiumClaim struct {
	ID             string   `json:"id"`
	Statement      string   `json:"statement"`
	EvidenceSHA256 string   `json:"evidence_sha256"`
	Author         string   `json:"author"`
	Dependencies   []string `json:"dependencies"`
	Revision       int      `json:"revision"`
	Stale          bool     `json:"stale"`
}

type fakeVestigiumFile struct {
	Schema string               `json:"schema"`
	Claims []fakeVestigiumClaim `json:"claims"`
}

func runFakeVestigiumFull(args []string) int {
	if len(args) == 0 {
		return 1
	}
	flags := map[string]string{}
	for i := 1; i+1 < len(args); i += 2 {
		flags[args[i]] = args[i+1]
	}
	filePath := flags["-file"]
	load := func() fakeVestigiumFile {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return fakeVestigiumFile{Schema: GraphSchema}
		}
		var doc fakeVestigiumFile
		_ = json.Unmarshal(raw, &doc)
		if doc.Schema == "" {
			doc.Schema = GraphSchema
		}
		return doc
	}
	save := func(doc fakeVestigiumFile) {
		b, _ := json.MarshalIndent(doc, "", "  ")
		_ = os.WriteFile(filePath, append(b, '\n'), 0o644)
	}
	emit := func(v any) int {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
		return 0
	}

	switch args[0] {
	case "add":
		doc := load()
		var deps []string
		if d := flags["-deps"]; d != "" {
			deps = strings.Split(d, ",")
		} else {
			deps = []string{}
		}
		c := fakeVestigiumClaim{
			ID:             flags["-id"],
			Statement:      flags["-statement"],
			EvidenceSHA256: flags["-sha256"],
			Author:         flags["-author"],
			Dependencies:   deps,
			Revision:       1,
			Stale:          false,
		}
		doc.Claims = append(doc.Claims, c)
		save(doc)
		return emit(c)

	case "revise":
		doc := load()
		targetID := flags["-id"]
		newSHA := flags["-sha256"]
		var prevRev int
		var prevSHA string
		var revised fakeVestigiumClaim
		byID := map[string]*fakeVestigiumClaim{}
		for i := range doc.Claims {
			byID[doc.Claims[i].ID] = &doc.Claims[i]
		}
		c := byID[targetID]
		prevRev = c.Revision
		prevSHA = c.EvidenceSHA256
		c.Revision++
		c.EvidenceSHA256 = newSHA
		c.Stale = false
		revised = *c

		// Transitive invalidation
		staleSet := map[string]bool{}
		changed := true
		for changed {
			changed = false
			for i := range doc.Claims {
				cl := &doc.Claims[i]
				if cl.ID == targetID || staleSet[cl.ID] {
					continue
				}
				for _, dep := range cl.Dependencies {
					if dep == targetID || staleSet[dep] {
						cl.Stale = true
						staleSet[cl.ID] = true
						changed = true
						break
					}
				}
			}
		}
		save(doc)
		inv := make([]string, 0, len(staleSet))
		for id := range staleSet {
			inv = append(inv, id)
		}
		sort.Strings(inv)
		return emit(map[string]any{
			"claim":                    revised,
			"previous_revision":        prevRev,
			"previous_evidence_sha256": prevSHA,
			"invalidated_dependents":   inv,
		})

	case "stale":
		doc := load()
		byID := map[string]fakeVestigiumClaim{}
		for _, c := range doc.Claims {
			byID[c.ID] = c
		}
		var depthOf func(id string) int
		depthOf = func(id string) int {
			c := byID[id]
			d := 0
			for _, dep := range c.Dependencies {
				if sub := depthOf(dep) + 1; sub > d {
					d = sub
				}
			}
			return d
		}
		var staleClaims []fakeVestigiumClaim
		for _, c := range doc.Claims {
			if c.Stale {
				staleClaims = append(staleClaims, c)
			}
		}
		sort.Slice(staleClaims, func(i, j int) bool {
			di, dj := depthOf(staleClaims[i].ID), depthOf(staleClaims[j].ID)
			if di != dj {
				return di < dj
			}
			return staleClaims[i].ID < staleClaims[j].ID
		})
		queue := make([]map[string]any, 0, len(staleClaims))
		for idx, c := range staleClaims {
			blocking := []string{}
			kind := "upstream_revised"
			for _, dep := range c.Dependencies {
				if byID[dep].Stale {
					blocking = append(blocking, dep)
					kind = "upstream_stale"
				}
			}
			sort.Strings(blocking)
			queue = append(queue, map[string]any{
				"priority":              idx + 1,
				"claim_id":              c.ID,
				"depth":                 depthOf(c.ID),
				"expired":               false,
				"blocking_dependencies": blocking,
				"reasons": []map[string]any{
					{"kind": kind, "source_id": NexumClaimID, "via_id": ""},
				},
			})
		}
		return emit(map[string]any{
			"total_claims":       len(doc.Claims),
			"stale_count":        len(staleClaims),
			"revalidation_queue": queue,
		})

	case "list":
		doc := load()
		entries := make([]map[string]any, 0, len(doc.Claims))
		for _, c := range doc.Claims {
			entries = append(entries, map[string]any{
				"claim":   c,
				"stale":   c.Stale,
				"expired": false,
			})
		}
		return emit(map[string]any{
			"schema": GraphSchema,
			"count":  len(doc.Claims),
			"claims": entries,
		})

	case "provenance":
		doc := load()
		byID := map[string]fakeVestigiumClaim{}
		for _, c := range doc.Claims {
			byID[c.ID] = c
		}
		target := byID[flags["-id"]]
		ancSet := map[string]fakeVestigiumClaim{}
		var walk func(id string) int
		walk = func(id string) int {
			c := byID[id]
			maxD := 0
			for _, dep := range c.Dependencies {
				ancSet[dep] = byID[dep]
				if d := walk(dep) + 1; d > maxD {
					maxD = d
				}
			}
			return maxD
		}
		depth := walk(target.ID)
		ancestors := make([]fakeVestigiumClaim, 0, len(ancSet))
		for _, a := range ancSet {
			ancestors = append(ancestors, a)
		}
		resp := map[string]any{
			"stale":     target.Stale,
			"expired":   false,
			"depth":     depth,
			"ancestors": ancestors,
		}
		if target.Stale {
			resp["stale_reasons"] = []map[string]any{
				{"kind": "upstream_stale", "source_id": NexumClaimID},
			}
		}
		return emit(resp)
	}
	return 1
}

func TestCLIRejectsFakeVestigiumThatSkipsInvalidation(t *testing.T) {
	tmpDir := t.TempDir()
	evDir := filepath.Join(tmpDir, "evidence")
	outDir := filepath.Join(tmpDir, "out")
	populateValidEvidence(t, evDir)
	fakeBin := makeHelperBinary(t, tmpDir, "fake-vestigium", "fake-vestigium-broken")

	var stderr bytes.Buffer
	rc := RunReleaseClaimsCLI([]string{"--vestigium", fakeBin, "--evidence", evDir, "--out", outDir}, &stderr)
	if rc == 0 {
		t.Fatal("expected non-zero exit code for broken fake vestigium")
	}
	if _, err := os.Stat(filepath.Join(outDir, "vestigium.json")); !os.IsNotExist(err) {
		t.Fatal("expected no vestigium.json on failure")
	}
}

func TestCLIRejectsNonexistentVestigiumAndFileOut(t *testing.T) {
	tmpDir := t.TempDir()
	evDir := filepath.Join(tmpDir, "evidence")
	outDir := filepath.Join(tmpDir, "out")
	populateValidEvidence(t, evDir)

	var stderr bytes.Buffer
	rc := RunReleaseClaimsCLI([]string{
		"--vestigium", filepath.Join(tmpDir, "no-such-vestigium"),
		"--evidence", evDir,
		"--out", outDir,
	}, &stderr)
	if rc == 0 {
		t.Fatal("expected non-zero exit code for missing vestigium")
	}

	fakeBin := makeHelperBinary(t, tmpDir, "fake-vestigium", "fake-vestigium-full")
	outAsFile := filepath.Join(tmpDir, "not-a-dir")
	_ = os.WriteFile(outAsFile, []byte("x"), 0o644)
	rc2 := RunReleaseClaimsCLI([]string{
		"--vestigium", fakeBin,
		"--evidence", evDir,
		"--out", outAsFile,
	}, &stderr)
	if rc2 == 0 {
		t.Fatal("expected non-zero exit code for file --out")
	}
}

func runEndToEndClaimsTest(t *testing.T, vestigiumBin, legatusBin string) {
	t.Helper()
	tmpDir := t.TempDir()
	evDir := filepath.Join(tmpDir, "evidence")
	outDir := filepath.Join(tmpDir, "out")
	populateValidEvidence(t, evDir)

	var stderr bytes.Buffer
	rc := RunReleaseClaimsCLI([]string{"--vestigium", vestigiumBin, "--evidence", evDir, "--out", outDir}, &stderr)
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%q", rc, stderr.String())
	}

	memPath := filepath.Join(outDir, "memory.json")
	repPath := filepath.Join(outDir, "vestigium.json")
	memBytes, err := os.ReadFile(memPath)
	if err != nil {
		t.Fatal(err)
	}
	repBytes, err := os.ReadFile(repPath)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := ParseStrictJSONObject(repBytes, "vestigium.json")
	if err != nil {
		t.Fatal(err)
	}
	if rep["schema"] != ReportSchema || rep["project"] != "vestigium" || rep["status"] != "ok" {
		t.Fatalf("bad envelope: %v", rep)
	}
	res := rep["result"].(map[string]any)
	if res["graph_file"] != "memory.json" || res["graph_schema"] != GraphSchema || !eqInt(res["total_claims"], 9) {
		t.Fatalf("unexpected graph metadata: %v", res)
	}
	if !eqInt(res["stale_before_revision"], 0) || res["original_graph_preserved"] != true {
		t.Fatalf("unexpected freshness metadata: %v", res)
	}
	if res["revised_claim_id"] != NexumClaimID || !eqInt(res["revised_revision"], 2) {
		t.Fatalf("unexpected probe metadata: %v", res)
	}
	if res["previous_evidence_sha256"] == res["revised_evidence_sha256"] {
		t.Fatal("expected distinct probe digest")
	}
	affected, _ := toStringSlice(res["affected_claim_ids"])
	unaffected, _ := toStringSlice(res["unaffected_claim_ids"])
	if !stringSlicesEqualSorted(affected, ExpectedAffectedIDs) || affected[len(affected)-1] != ConclusionClaimID {
		t.Fatalf("unexpected affected ids: %v", affected)
	}
	if !stringSlicesEqualSorted(unaffected, ExpectedUnaffectedIDs) {
		t.Fatalf("unexpected unaffected ids: %v", unaffected)
	}
	if SHA256Bytes(memBytes) != res["graph_sha256"] {
		t.Fatal("memory.json digest mismatch")
	}

	// Verify no private paths leaked into memory.json or vestigium.json
	for _, frag := range []string{tmpDir, evDir, outDir, vestigiumBin, "/Users/", "/private/tmp/", "/var/"} {
		if strings.Contains(string(repBytes), frag) {
			t.Fatalf("private path leaked into vestigium.json: %s", frag)
		}
		if strings.Contains(string(memBytes), frag) {
			t.Fatalf("private path leaked into memory.json: %s", frag)
		}
	}

	// Idempotent with --out == --evidence
	for range 2 {
		rc2 := RunReleaseClaimsCLI([]string{"--vestigium", vestigiumBin, "--evidence", evDir, "--out", evDir}, &stderr)
		if rc2 != 0 {
			t.Fatalf("shared dir run failed: rc=%d stderr=%q", rc2, stderr.String())
		}
	}

	// Rejects symlink output target without clobbering victim
	symOutDir := filepath.Join(tmpDir, "sym-out")
	_ = os.MkdirAll(symOutDir, 0o755)
	victim := filepath.Join(tmpDir, "victim.txt")
	_ = os.WriteFile(victim, []byte("do-not-clobber"), 0o644)
	_ = os.Symlink(victim, filepath.Join(symOutDir, "vestigium.json"))
	rc3 := RunReleaseClaimsCLI([]string{"--vestigium", vestigiumBin, "--evidence", evDir, "--out", symOutDir}, &stderr)
	if rc3 == 0 {
		t.Fatal("expected non-zero exit for symlink output target")
	}
	kept, _ := os.ReadFile(victim)
	if string(kept) != "do-not-clobber" {
		t.Fatalf("victim clobbered: %q", string(kept))
	}

	// Failed report emits no output
	badOut := filepath.Join(tmpDir, "bad-out")
	badFab, _ := marshalPrettyJSON(makeSampleReport("fabrica", "error", ReportSchema, "", nil))
	_ = os.WriteFile(filepath.Join(evDir, "fabrica.json"), badFab, 0o644)
	rc4 := RunReleaseClaimsCLI([]string{"--vestigium", vestigiumBin, "--evidence", evDir, "--out", badOut}, &stderr)
	if rc4 == 0 {
		t.Fatal("expected failure on error fabrica report")
	}
	if _, err := os.Stat(filepath.Join(badOut, "vestigium.json")); !os.IsNotExist(err) {
		t.Fatal("expected no vestigium.json on error report")
	}

	if legatusBin != "" {
		if info, err := os.Stat(legatusBin); err == nil && info.Mode().IsRegular() {
			cmd := exec.Command(legatusBin, "validate", repPath)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("legatus validate failed: %v\n%s", err, string(out))
			}
		}
	}
}

func TestCLIEndToEndWithSimulatedVestigium(t *testing.T) {
	fakeBin := makeHelperBinary(t, t.TempDir(), "fake-vestigium-full", "fake-vestigium-full")
	runEndToEndClaimsTest(t, fakeBin, "")
}

func TestCLIEndToEndRealVestigiumIfPresent(t *testing.T) {
	vestigiumBin := os.Getenv("VESTIGIUM")
	if vestigiumBin == "" {
		t.Skip("VESTIGIUM env var not set; skipping real binary integration test")
	}
	if info, err := os.Stat(vestigiumBin); err != nil || !info.Mode().IsRegular() {
		t.Skipf("vestigium binary not present at %s", vestigiumBin)
	}
	runEndToEndClaimsTest(t, vestigiumBin, os.Getenv("LEGATUS"))
}

// Keep slices import referenced when needed in helper assertions.
var _ = slices.Equal[[]string]
