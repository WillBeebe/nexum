package release

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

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
		"log":         "ok  app  2.05s\n?  app/docs  [no test files]\n",
		"started":     "start",
		"ended":       "end",
		"vet.exit":    "0",
		"test.exit":   "0",
		"vet":         "",
		"python.exit": "0",
		"python":      "Ran 3 tests in 1.000s\n\nOK\n",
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
	if res["python_tests"] != 3 {
		t.Fatalf("python_tests=%v, want 3", res["python_tests"])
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
		{"python_exit_1", "python.exit", "1"},
		{"missing_pkg", "log", "ok  app  2.05s\n"},
		{"cached_pkg", "log", "ok  app  (cached)\n?  app/docs  [no test files]\n"},
		{"data_race", "log", "ok  app  1.0s\n?  app/docs  [no test files]\nWARNING: DATA RACE\n"},
		{"python_skipped", "python", "Ran 3 tests in 0.1s\n\nOK (skipped=2)\n"},
		{"python_resource_warning", "python", "ResourceWarning: unclosed\nRan 3 tests in 0.1s\n\nOK\n"},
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
	baseDir, nexumSrc, _ := setupCollectFixture(t)
	evidenceDir := filepath.Join(baseDir, "evidence")
	for suffix, text := range map[string]string{
		"log":       "ok  app  2.05s\n?  app/docs  [no test files]\n",
		"started":   "start",
		"ended":     "end",
		"vet.exit":  "0",
		"test.exit": "0",
		"vet":       "",
	} {
		if err := os.WriteFile(filepath.Join(evidenceDir, "nectere."+suffix), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dep := nexumSrc
	rep, err := CollectReport(baseDir, "nectere", makeCollectRunner(t, &dep, true))
	if err != nil {
		t.Fatalf("CollectReport nectere failed: %v", err)
	}
	res := rep["result"].(map[string]any)
	if res["module_file"] != "../nectere.mod" {
		t.Fatalf("module_file=%v, want ../nectere.mod", res["module_file"])
	}
}
