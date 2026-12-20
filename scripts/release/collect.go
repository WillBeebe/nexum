package release

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var (
	testedPkgRe   = regexp.MustCompile(`(?m)^ok[ \t]+(\S+)[ \t]+[0-9.]+s[ \t]*$`)
	emptyPkgRe    = regexp.MustCompile(`(?m)^\?[ \t]+(\S+)[ \t]+\[no test files\][ \t]*$`)
	testFailureRe = regexp.MustCompile(`(?m)^(?:FAIL\b|panic:|WARNING: DATA RACE|--- FAIL:)`)
	pythonSuiteRe = regexp.MustCompile(`(?m)^Ran ([0-9]+) tests? in .+?\n\s*OK\s*\z`)
)

// GoRunner executes a `go <args...>` command inside checkoutDir.
type GoRunner func(checkoutDir string, args []string) (string, error)

func defaultGoRunner(checkoutDir string, args []string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = checkoutDir
	cmd.Env = append(os.Environ(),
		"GOWORK=off",
		"GOPROXY=off",
		"GOTOOLCHAIN=local",
		"GOFLAGS=-mod=readonly",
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
	runGo := func(args ...string) (string, error) {
		if name == "nectere" && len(args) > 0 && args[0] == "list" {
			args = append([]string{"list", "-modfile=../nectere.mod"}, args[1:]...)
		}
		return runner(checkoutDir, args)
	}

	if name != "nexum" {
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

	modFile := "go.mod"
	if name == "nectere" {
		modFile = "../nectere.mod"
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

	if name == "comlink" {
		pyOut, err := readEvidence("python")
		if err != nil {
			return nil, err
		}
		m := pythonSuiteRe.FindSubmatch(pyOut)
		if m == nil || bytes.Contains(pyOut, []byte("ResourceWarning")) {
			return nil, gateErrorf("Comlink requires the complete Python suite with no skips or resource warnings")
		}
		n, err := strconv.Atoi(string(m[1]))
		if err != nil {
			return nil, gateErrorf("invalid Python test count: %v", err)
		}
		pyExit, err := passed("python")
		if err != nil {
			return nil, err
		}
		result["python_exit"] = pyExit
		result["python_tests"] = n
		result["python_log_sha256"] = SHA256Bytes(pyOut)
		summary += fmt.Sprintf(" All %d Python tests passed.", n)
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
