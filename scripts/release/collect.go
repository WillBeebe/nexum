package release

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	testedPkgRe   = regexp.MustCompile(`(?m)^ok[ \t]+(\S+)[ \t]+[0-9.]+s[ \t]*$`)
	emptyPkgRe    = regexp.MustCompile(`(?m)^\?[ \t]+(\S+)[ \t]+\[no test files\][ \t]*$`)
	testFailureRe = regexp.MustCompile(`(?m)^(?:FAIL\b|panic:|WARNING: DATA RACE|--- FAIL:)`)
)

// Go test -json interleaves packages. Require a fresh, complete run of each
// adapter package and count top-level tests once, independently of subtests.
func countAdapterTests(log []byte, packages []string) (int, error) {
	pending := make(map[string]bool)
	for _, name := range packages {
		pending[name] = true
	}
	running := make(map[string]map[string]bool)
	dec := json.NewDecoder(bytes.NewReader(log))
	count := 0
	for {
		var e struct{ Action, Package, Test, Output string }
		if err := dec.Decode(&e); err == io.EOF {
			break
		} else if err != nil {
			return 0, gateErrorf("invalid adapter test log: %v", err)
		}
		tests := running[e.Package]
		switch e.Action {
		case "start":
			if !pending[e.Package] || tests != nil {
				return 0, gateErrorf("unexpected adapter package %q", e.Package)
			}
			running[e.Package] = make(map[string]bool)
		case "run":
			if tests == nil || e.Test == "" || tests[e.Test] {
				return 0, gateErrorf("unexpected adapter test %q", e.Test)
			}
			tests[e.Test] = true
		case "pass":
			if e.Test == "" {
				if tests == nil || len(tests) != 0 {
					return 0, gateErrorf("incomplete adapter package %q", e.Package)
				}
				delete(running, e.Package)
				delete(pending, e.Package)
			} else {
				if !tests[e.Test] {
					return 0, gateErrorf("unexpected adapter result %q", e.Test)
				}
				delete(tests, e.Test)
				if !strings.Contains(e.Test, "/") {
					count++
				}
			}
		case "output":
			if strings.Contains(e.Output, "(cached)") {
				return 0, gateErrorf("cached adapter test output")
			}
		case "pause", "cont", "build-output":
		default:
			return 0, gateErrorf("unexpected adapter test event %q", e.Action)
		}
	}
	if len(pending) != 0 || count == 0 {
		return 0, gateErrorf("incomplete or empty adapter test suite")
	}
	return count, nil
}

// GoRunner executes a `go <args...>` command inside checkoutDir.
type GoRunner func(checkoutDir string, args []string) (string, error)

func defaultGoRunner(checkoutDir string, args []string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = checkoutDir
	cmd.Env = append(os.Environ(),
		"GOWORK=off",
		"GOPROXY=off",
		"GOTOOLCHAIN=local",
		"GOFLAGS=-mod=readonly -buildvcs=false",
	)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// CollectReport translates an isolated run's test logs and exit codes into an agent-report/v1 map.
func CollectReport(baseDir, name string, runner GoRunner) (map[string]any, error) {
	if !slices.Contains(SourceProjects, name) {
		return nil, gateErrorf("unsupported project %q", name)
	}
	if runner == nil {
		runner = defaultGoRunner
	}
	evidenceDir := filepath.Join(baseDir, "evidence")
	checkoutDir := filepath.Join(baseDir, "check", name)

	pins := make(map[string]string, len(SourceProjects))
	for _, p := range SourceProjects {
		pin, _, err := LoadGitSHAFile(evidenceDir, p)
		if err != nil {
			return nil, err
		}
		pins[p] = pin
	}

	readEvidence := func(suffix string) ([]byte, error) {
		return os.ReadFile(filepath.Join(evidenceDir, name+"."+suffix))
	}
	passed := func(stage string) (int, error) {
		raw, err := readEvidence(stage + ".exit")
		if err != nil {
			return 0, err
		}
		if !bytes.Equal(bytes.TrimSpace(raw), []byte("0")) {
			return 0, gateErrorf("%s failed %s", name, stage)
		}
		return 0, nil
	}
	modFile := "go.mod"
	if name == "nectere" {
		if _, err := os.Stat(filepath.Join(baseDir, "check", "nectere.mod")); err == nil {
			modFile = "../nectere.mod"
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	runGo := func(args ...string) (string, error) {
		if modFile != "go.mod" && len(args) > 0 && args[0] == "list" {
			args = append([]string{"list", "-modfile=../nectere.mod"}, args[1:]...)
		}
		return runner(checkoutDir, args)
	}

	var published string
	if name == "nectere" && modFile == "go.mod" {
		if _, err := runGo("mod", "verify"); err != nil {
			return nil, err
		}
		mod, err := runGo("list", "-m", "-f", "{{if not .Replace}}{{.Version}}\t{{.Sum}}\t{{.Dir}}{{end}}", "github.com/WillBeebe/nexum/v3")
		if err != nil {
			return nil, err
		}
		fields := strings.SplitN(mod, "\t", 3)
		if len(fields) != 3 || !strings.HasPrefix(fields[0], "v3.") || !strings.HasPrefix(fields[1], "h1:") || !filepath.IsAbs(fields[2]) {
			return nil, gateErrorf("missing published Nexum dependency")
		}
		if err := exec.Command("diff", "-qr", filepath.Join(baseDir, "check", "nexum"), fields[2]).Run(); err != nil {
			return nil, gateErrorf("published Nexum differs from selected revision: %v", err)
		}
		published = fields[0] + " " + fields[1]
	} else if name != "nexum" {
		dep, err := runGo("list", "-m", "-f", "{{.Dir}}", "github.com/WillBeebe/nexum/v3")
		if err != nil {
			return nil, err
		}
		depInfo, err1 := os.Stat(dep)
		wantInfo, err2 := os.Stat(filepath.Join(baseDir, "check", "nexum"))
		if dep == "" || err1 != nil || err2 != nil || !os.SameFile(depInfo, wantInfo) {
			return nil, gateErrorf("%s does not use the selected Nexum checkout", name)
		}
	}

	logBytes, err := readEvidence("log")
	if err != nil {
		return nil, err
	}
	pkgOut, err := runGo("list", "-race", "./...")
	if err != nil {
		return nil, err
	}
	var packages []string
	for _, line := range strings.Split(pkgOut, "\n") {
		line = strings.TrimRight(line, "\r")
		if line != "" {
			packages = append(packages, line)
		}
	}

	testedMatches := testedPkgRe.FindAllSubmatch(logBytes, -1)
	emptyMatches := emptyPkgRe.FindAllSubmatch(logBytes, -1)
	seen := make([]string, 0, len(testedMatches)+len(emptyMatches))
	for _, m := range testedMatches {
		seen = append(seen, string(m[1]))
	}
	for _, m := range emptyMatches {
		seen = append(seen, string(m[1]))
	}
	sort.Strings(seen)
	sort.Strings(packages)
	if !slices.Equal(seen, packages) {
		return nil, gateErrorf("%s has missing, duplicate or failed packages", name)
	}
	if testFailureRe.Match(logBytes) {
		return nil, gateErrorf("%s test failure in log", name)
	}

	goVersion, err := runGo("version")
	if err != nil {
		return nil, err
	}
	startedBytes, err := readEvidence("started")
	if err != nil {
		return nil, err
	}
	endedBytes, err := readEvidence("ended")
	if err != nil {
		return nil, err
	}
	vetExit, err := passed("vet")
	if err != nil {
		return nil, err
	}
	testExit, err := passed("test")
	if err != nil {
		return nil, err
	}
	vetBytes, err := readEvidence("vet")
	if err != nil {
		return nil, err
	}

	result := map[string]any{
		"source_revision":        pins[name],
		"nexum_revision":         pins["nexum"],
		"go":                     goVersion,
		"module_file":            modFile,
		"started":                strings.TrimSpace(string(startedBytes)),
		"finished":               strings.TrimSpace(string(endedBytes)),
		"vet_exit":               vetExit,
		"test_exit":              testExit,
		"race":                   true,
		"tested_packages":        len(testedMatches),
		"packages_without_tests": len(emptyMatches),
		"test_log_sha256":        SHA256Bytes(logBytes),
		"vet_log_sha256":         SHA256Bytes(vetBytes),
	}

	summary := fmt.Sprintf("Go vet passed. Race tests passed in %d packages at %s.", len(testedMatches), pins[name][:8])
	if name != "nexum" {
		summary += fmt.Sprintf(" Tested against Nexum %s.", pins["nexum"][:8])
	}

	if published != "" {
		result["published_nexum"] = published
	}

	if name == "comlink" {
		adapterOut, err := readEvidence("adapter")
		if err != nil {
			return nil, err
		}
		adapterPkgs, err := runGo("list", "-race", "./adapter/...")
		if err != nil {
			return nil, err
		}
		n, err := countAdapterTests(adapterOut, strings.Fields(adapterPkgs))
		if err != nil {
			return nil, err
		}
		adapterExit, err := passed("adapter")
		if err != nil {
			return nil, err
		}
		result["adapter_exit"] = adapterExit
		result["adapter_tests"] = n
		result["adapter_log_sha256"] = SHA256Bytes(adapterOut)
		summary += fmt.Sprintf(" All %d adapter tests passed.", n)
	}

	if name == "nectere" {
		handoff, err := readEvidence("handoff")
		if err != nil {
			return nil, err
		}
		exit, err := passed("handoff")
		if err != nil {
			return nil, err
		}
		if testFailureRe.Match(handoff) || bytes.Contains(handoff, []byte("(cached)")) || bytes.Contains(handoff, []byte("--- SKIP:")) {
			return nil, gateErrorf("failed, cached or skipped Nexum handoff")
		}
		for _, suffix := range []string{"", "/reproduction", "/aggregation", "/counterexample"} {
			want := "--- PASS: TestNexumRequiredMethods" + suffix + " ("
			if bytes.Count(handoff, []byte(want)) != 1 {
				return nil, gateErrorf("expected one passing TestNexumRequiredMethods%s", suffix)
			}
		}
		result["handoff_exit"] = exit
		result["handoff_log_sha256"] = SHA256Bytes(handoff)
		summary += " Verified all three Nexum handoff methods."
	}

	if err := CheckResults(name, result, pins); err != nil {
		return nil, err
	}

	return map[string]any{
		"schema":  ReportSchema,
		"project": name,
		"status":  "ok",
		"summary": summary,
		"result":  result,
	}, nil
}

// RunCollectCLI implements the collect CLI entrypoint.
func RunCollectCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "Usage: collect RUN_DIR PROJECT")
		return 2
	}
	absRun, err := filepath.Abs(args[0])
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if resolved, err := filepath.EvalSymlinks(absRun); err == nil {
		absRun = resolved
	}
	rep, err := CollectReport(absRun, args[1], nil)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	out, err := marshalPrettyJSON(rep)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	_, _ = stdout.Write(out)
	return 0
}
