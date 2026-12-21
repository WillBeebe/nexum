package release

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const adapterLog = `{"Action":"start","Package":"app"}
{"Action":"run","Package":"app","Test":"TestCall"}
{"Action":"pass","Package":"app","Test":"TestCall"}
{"Action":"pass","Package":"app"}
`

func setupCollectFixture(t *testing.T) (baseDir, nexumSrc string, writeEv func(suffix, text string)) {
	t.Helper()
	baseDir = t.TempDir()
	nexumSrc = filepath.Join(baseDir, "check", "nexum")
	if err := os.MkdirAll(nexumSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	evidenceDir := filepath.Join(baseDir, "evidence")
	if err := os.MkdirAll(evidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for idx, name := range SourceProjects {
		sha := strings.Repeat(string(rune('1'+idx)), 40)
		if err := os.WriteFile(filepath.Join(evidenceDir, name+".sha"), []byte(sha), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeEv = func(suffix, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(evidenceDir, "comlink."+suffix), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for suffix, text := range map[string]string{
		"log":          "ok  app  2.05s\n?  app/docs  [no test files]\n",
		"started":      "start",
		"ended":        "end",
		"vet.exit":     "0",
		"test.exit":    "0",
		"vet":          "",
		"adapter.exit": "0",
		"adapter":      adapterLog,
	} {
		writeEv(suffix, text)
	}
	return baseDir, nexumSrc, writeEv
}

func makeCollectRunner(t *testing.T, depDir *string, expectModfile bool) GoRunner {
	t.Helper()
	return func(checkoutDir string, args []string) (string, error) {
		if len(args) > 0 && args[0] == "version" {
			return "go version go1.26.0", nil
		}
		if slices.Contains(args, "-m") {
			return *depDir, nil
		}
		if slices.Equal(args, []string{"list", "-race", "./adapter/..."}) {
			return "app", nil
		}
		want := []string{"list", "-race", "./..."}
		if expectModfile {
			want = []string{"list", "-modfile=../nectere.mod", "-race", "./..."}
		}
		if !slices.Equal(args, want) {
			t.Fatalf("unexpected go args %v, want %v", args, want)
		}
		return "app\napp/docs\n", nil
	}
}

func TestCollectPackageCountsAndPins(t *testing.T) {
	baseDir, nexumSrc, _ := setupCollectFixture(t)
	dep := nexumSrc
	rep, err := CollectReport(baseDir, "comlink", makeCollectRunner(t, &dep, false))
	if err != nil {
		t.Fatalf("CollectReport failed: %v", err)
	}
	res := rep["result"].(map[string]any)
	if res["tested_packages"] != 1 {
		t.Fatalf("tested_packages=%v, want 1", res["tested_packages"])
	}
	if res["packages_without_tests"] != 1 {
		t.Fatalf("packages_without_tests=%v, want 1", res["packages_without_tests"])
	}
	if res["adapter_tests"] != 1 || res["adapter_log_sha256"] != SHA256Bytes([]byte(adapterLog)) {
		t.Fatalf("unexpected adapter test evidence: %v", res)
	}
	if res["source_revision"] != strings.Repeat("2", 40) {
		t.Fatalf("source_revision=%v", res["source_revision"])
	}
	if res["nexum_revision"] != strings.Repeat("1", 40) {
		t.Fatalf("nexum_revision=%v", res["nexum_revision"])
	}
}

func TestCollectWrongDependency(t *testing.T) {
	baseDir, _, _ := setupCollectFixture(t)
	wrongDep := baseDir
	_, err := CollectReport(baseDir, "comlink", makeCollectRunner(t, &wrongDep, false))
	var ge *GateError
	if !errors.As(err, &ge) {
		t.Fatalf("expected GateError, got %v", err)
	}
}

func TestCollectFailedIncompleteAndCachedRuns(t *testing.T) {
	baseDir, nexumSrc, writeEv := setupCollectFixture(t)
	dep := nexumSrc
	runner := makeCollectRunner(t, &dep, false)

	cases := []struct {
		name        string
		suffix      string
		replacement string
	}{
		{"test_exit_1", "test.exit", "1"},
		{"vet_exit_1", "vet.exit", "1"},
		{"adapter_exit_1", "adapter.exit", "1"},
		{"missing_pkg", "log", "ok  app  2.05s\n"},
		{"cached_pkg", "log", "ok  app  (cached)\n?  app/docs  [no test files]\n"},
		{"data_race", "log", "ok  app  1.0s\n?  app/docs  [no test files]\nWARNING: DATA RACE\n"},
		{"adapter_skipped", "adapter", strings.Replace(adapterLog, "pass", "skip", 1)},
		{"adapter_failed", "adapter", strings.Replace(adapterLog, "pass", "fail", 1)},
		{"adapter_missing", "adapter", strings.ReplaceAll(adapterLog, "app", "other")},
		{"adapter_cached", "adapter", adapterLog + `{"Action":"output","Output":"ok app (cached)"}`},
		{"adapter_incomplete", "adapter", strings.Split(adapterLog, `{"Action":"pass"`)[0]},
		{"adapter_malformed", "adapter", adapterLog + "{"},
		{"adapter_duplicate", "adapter", adapterLog + adapterLog},
		{"adapter_empty", "adapter", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(baseDir, "evidence", "comlink."+tc.suffix)
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.WriteFile(p, before, 0o644) }()
			writeEv(tc.suffix, tc.replacement)
			_, err = CollectReport(baseDir, "comlink", runner)
			var ge *GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected GateError for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestCollectNectereModfile(t *testing.T) {
	const handoff = `--- PASS: TestNexumRequiredMethods (0.12s)
    --- PASS: TestNexumRequiredMethods/reproduction (0.04s)
    --- PASS: TestNexumRequiredMethods/aggregation (0.04s)
    --- PASS: TestNexumRequiredMethods/counterexample (0.04s)
`
	baseDir, nexumSrc, _ := setupCollectFixture(t)
	evidenceDir := filepath.Join(baseDir, "evidence")
	for suffix, text := range map[string]string{
		"log":          "ok  app  2.05s\n?  app/docs  [no test files]\n",
		"started":      "start",
		"ended":        "end",
		"vet.exit":     "0",
		"test.exit":    "0",
		"vet":          "",
		"handoff":      handoff,
		"handoff.exit": "0",
	} {
		if err := os.WriteFile(filepath.Join(evidenceDir, "nectere."+suffix), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dep := nexumSrc
	if err := os.WriteFile(filepath.Join(baseDir, "check", "nectere.mod"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := CollectReport(baseDir, "nectere", makeCollectRunner(t, &dep, true))
	if err != nil {
		t.Fatalf("CollectReport nectere failed: %v", err)
	}
	res := rep["result"].(map[string]any)
	if res["module_file"] != "../nectere.mod" {
		t.Fatalf("module_file=%v, want ../nectere.mod", res["module_file"])
	}
	if res["handoff_log_sha256"] != SHA256Bytes([]byte(handoff)) {
		t.Fatal("missing tagged handoff digest")
	}
	t.Run("published module", func(t *testing.T) {
		mod := filepath.Join(baseDir, "check", "nectere.mod")
		if err := os.Remove(mod); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(mod, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}()
		dir := t.TempDir()
		version := "v3.7.0\th1:fixture\t" + dir
		run := func(checkoutDir string, args []string) (string, error) {
			if slices.Equal(args, []string{"mod", "verify"}) {
				return "all modules verified", nil
			}
			if slices.Contains(args, "-m") {
				return version, nil
			}
			return makeCollectRunner(t, &dep, false)(checkoutDir, args)
		}
		report, err := CollectReport(baseDir, "nectere", run)
		if err != nil || report["result"].(map[string]any)["published_nexum"] != "v3.7.0 h1:fixture" {
			t.Fatalf("published report %v: %v", report, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "extra.go"), []byte("package changed"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := CollectReport(baseDir, "nectere", run); err == nil {
			t.Fatal("accepted changed dependency")
		}
		version = ""
		if _, err := CollectReport(baseDir, "nectere", run); err == nil {
			t.Fatal("accepted replaced dependency")
		}
	})
	for name, altered := range map[string]string{
		"missing":   "",
		"skipped":   strings.Replace(handoff, "PASS", "SKIP", 1),
		"partial":   strings.Replace(handoff, "aggregation", "other", 1),
		"cached":    handoff + "(cached)",
		"failed":    handoff + "FAIL",
		"duplicate": handoff + handoff,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(evidenceDir, "nectere.handoff"), []byte(altered), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := CollectReport(baseDir, "nectere", makeCollectRunner(t, &dep, true)); err == nil {
				t.Fatal("accepted invalid handoff")
			}
		})
	}
}
