package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var expectedFiles = []string{
	"agents.md",
	"blueprint.css",
	"device-dark.svg",
	"device-light.svg",
	"ecosystem.js",
	"engineering.html",
	"favicon.ico",
	"favicon.png",
	"favicon.svg",
	"fonts.css",
	"fonts/cinzel-OFL.txt",
	"fonts/cinzel.woff2",
	"fonts/ibm-plex-mono-400.woff2",
	"fonts/ibm-plex-mono-500.woff2",
	"fonts/ibm-plex-mono-600.woff2",
	"fonts/ibm-plex-mono-OFL.txt",
	"fonts/instrument-sans-OFL.txt",
	"fonts/instrument-sans.woff2",
	"identity.css",
	"identity.js",
	"index.html",
	"shell.css",
	"site.js",
	"style.css",
	"tokens.css",
	"vercel.json",
}

func realSiteDir(t *testing.T) string {
	t.Helper()
	dir, err := resolveSiteRoot("")
	if err != nil {
		t.Fatalf("resolveSiteRoot: %v", err)
	}
	return dir
}

func cloneSiteDir(t *testing.T, srcRoot string) string {
	t.Helper()
	dstRoot := t.TempDir()
	files := append([]string{"index.html"}, assets...)
	for _, stem := range fariStylesheets {
		files = append(files, stem+".fari")
	}
	for _, name := range files {
		rel := filepath.FromSlash(name)
		dst := filepath.Join(dstRoot, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
		if err := copyFile(filepath.Join(srcRoot, rel), dst); err != nil {
			t.Fatalf("copy %s: %v", name, err)
		}
	}
	return dstRoot
}

func buildTestSite(t *testing.T) (outDir, page, eng string) {
	t.Helper()
	siteDir := realSiteDir(t)
	outDir = filepath.Join(t.TempDir(), "dist")
	var stdout bytes.Buffer
	if err := run([]string{"-site", siteDir, "-out", outDir}, &stdout); err != nil {
		t.Fatalf("build failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "(26 assets)") {
		t.Fatalf("unexpected build output: %q", stdout.String())
	}
	pageBytes, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	engBytes, err := os.ReadFile(filepath.Join(outDir, "engineering.html"))
	if err != nil {
		t.Fatal(err)
	}
	return outDir, string(pageBytes), string(engBytes)
}

func TestSiteCheckRealSite(t *testing.T) {
	siteDir := realSiteDir(t)
	var out bytes.Buffer
	if err := run([]string{"-check", "-site", siteDir}, &out); err != nil {
		t.Fatalf("nexum-site -check failed: %v", err)
	}
	if !strings.Contains(out.String(), "OK (26 assets verified)") {
		t.Fatalf("unexpected check output: %q", out.String())
	}
}

func TestPublicFilesAndBrief(t *testing.T) {
	outDir, page, _ := buildTestSite(t)

	var gotFiles []string
	if err := filepath.WalkDir(outDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(outDir, p)
		if err != nil {
			return err
		}
		gotFiles = append(gotFiles, filepath.ToSlash(rel))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(gotFiles)
	if !slices.Equal(gotFiles, expectedFiles) {
		t.Fatalf("output files = %v, want %v", gotFiles, expectedFiles)
	}

	briefRE := regexp.MustCompile(`(?s)<textarea id="agent-instructions"[^>]*>(.*?)</textarea>`)
	m := briefRE.FindStringSubmatch(page)
	if len(m) < 2 {
		t.Fatal("missing #agent-instructions textarea")
	}
	brief := m[1]
	agentsBytes, err := os.ReadFile(filepath.Join(outDir, "agents.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal([]byte(html.UnescapeString(brief)), agentsBytes) {
		t.Fatal("#agent-instructions textarea does not match agents.md bytes")
	}
	for _, needle := range []string{"v3.13.0", "engineering.html", "GenerateThresholdKey"} {
		if !strings.Contains(brief, needle) {
			t.Errorf("agent brief missing %q", needle)
		}
	}
	if strings.Contains(page, "nexum/v2/") {
		t.Error("page contains stale nexum/v2/ reference")
	}
	if placeholderRE.MatchString(page) {
		t.Error("page contains unresolved placeholder or v2-kit reference")
	}

	rawVercel, err := os.ReadFile(filepath.Join(outDir, "vercel.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vercel struct {
		Redirects []struct {
			Source string `json:"source"`
		} `json:"redirects"`
	}
	if err := json.Unmarshal(rawVercel, &vercel); err != nil {
		t.Fatalf("invalid vercel.json: %v", err)
	}
	if len(vercel.Redirects) == 0 || vercel.Redirects[0].Source != "/nectere" {
		t.Fatalf("unexpected vercel redirects: %+v", vercel.Redirects)
	}
}

func TestHomepageEcosystemNavAndViews(t *testing.T) {
	_, page, _ := buildTestSite(t)

	seenIDs := make(map[string]bool)
	for _, m := range htmlIDRE.FindAllStringSubmatch(page, -1) {
		if seenIDs[m[1]] {
			t.Errorf("duplicate id %q in index.html", m[1])
		}
		seenIDs[m[1]] = true
	}
	for _, view := range []string{"agreement", "inspector", "guide"} {
		if !seenIDs[view] {
			t.Errorf("missing view id %q", view)
		}
	}

	wantOrder := []string{"plan", "patch", "window", "safety", "decision"}
	for _, attr := range []string{"node", "step", "caption", "record"} {
		re := regexp.MustCompile(`data-` + attr + `="([^"]+)"`)
		var got []string
		for _, m := range re.FindAllStringSubmatch(page, -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, wantOrder) {
			t.Errorf("data-%s order = %v, want %v", attr, got, wantOrder)
		}
	}

	chapterRE := regexp.MustCompile(`data-chapter="([^"]+)"`)
	var chapters []string
	for _, m := range chapterRE.FindAllStringSubmatch(page, -1) {
		chapters = append(chapters, m[1])
	}
	if want := []string{"start", "demo", "review"}; !slices.Equal(chapters, want) {
		t.Errorf("data-chapter order = %v, want %v", chapters, want)
	}

	railMatch := ecoNavRE.FindStringSubmatch(page)
	if len(railMatch) < 2 {
		t.Fatal("missing Catena ecosystem nav rail")
	}
	var railLabels []string
	for _, m := range ecoLinkRE.FindAllStringSubmatch(railMatch[1], -1) {
		railLabels = append(railLabels, m[1])
	}
	if want := []string{"Nexum", "Catena", "Nectere", "Cogitamus", "Fari", "Comlink", "Memoria", "Eventum", "Overview", "Engineering", "README"}; !slices.Equal(railLabels, want) {
		t.Errorf("ecosystem rail = %v, want %v", railLabels, want)
	}
	for _, needle := range []string{"./engineering.html", `id="loop"`} {
		if !strings.Contains(page, needle) {
			t.Errorf("index.html missing %q", needle)
		}
	}
	if strings.Contains(page, `id="theme-toggle"`) {
		t.Error("index.html must not contain removed theme-toggle")
	}
}

func TestEngineeringPageContractAndPlates(t *testing.T) {
	_, _, eng := buildTestSite(t)

	for _, asset := range []string{"./fonts.css", "./tokens.css", "./shell.css", "./blueprint.css", "./identity.css", "./ecosystem.js", `href="./index.html"`, `id="loop"`} {
		if !strings.Contains(eng, asset) {
			t.Errorf("engineering.html missing %q", asset)
		}
	}
	for _, disallowed := range []string{"../shared/", `id="agent-brief"`, "data-eco-brief-open"} {
		if strings.Contains(eng, disallowed) {
			t.Errorf("engineering.html contains disallowed %q", disallowed)
		}
	}
	if !engBodyRE.MatchString(eng) {
		t.Error("engineering.html body missing data-root/data-project/data-page attributes")
	}

	seenIDs := make(map[string]bool)
	for _, m := range htmlIDRE.FindAllStringSubmatch(eng, -1) {
		if seenIDs[m[1]] {
			t.Errorf("duplicate id %q in engineering.html", m[1])
		}
		seenIDs[m[1]] = true
	}
	for _, plate := range []string{"cat-nex-001", "cat-nex-002", "cat-nex-003", "cat-nex-004"} {
		if !strings.Contains(eng, `data-bp-id="`+plate+`"`) {
			t.Errorf("engineering.html missing plate %q", plate)
		}
	}
	for i := 1; i <= 21; i++ {
		idAttr := `id="c` + strconv.Itoa(i) + `"`
		if !strings.Contains(eng, idAttr) {
			t.Errorf("engineering.html missing numbered note %s", idAttr)
		}
	}
	if strings.Contains(eng, "<style>") {
		t.Error("engineering.html must not contain inline <style> block")
	}
}

func TestHandoffStepperStateFencingAndWording(t *testing.T) {
	_, _, eng := buildTestSite(t)

	selRE := regexp.MustCompile(`data-handoff-idx="(\d+)"[^>]*aria-selected="(true|false)"`)
	matches := selRE.FindAllStringSubmatch(eng, -1)
	want := [][2]string{
		{"0", "false"},
		{"1", "false"},
		{"2", "false"},
		{"3", "false"},
		{"4", "true"},
	}
	if len(matches) != len(want) {
		t.Fatalf("handoff stepper count = %d, want %d", len(matches), len(want))
	}
	for i, w := range want {
		if matches[i][1] != w[0] || matches[i][2] != w[1] {
			t.Errorf("stepper[%d] = (%s, %s), want (%s, %s)", i, matches[i][1], matches[i][2], w[0], w[1])
		}
	}
	for _, needle := range []string{
		"loadRecord(4);",
		"patch · Gen 2 (Gen 1 fenced)",
		"window · Gen 1 Handoff",
		"Illustrative Byte Check Passed",
	} {
		if !strings.Contains(eng, needle) {
			t.Errorf("engineering.html missing %q", needle)
		}
	}
	if strings.Contains(eng, "VERIFIED OFFLINE") {
		t.Error("engineering.html must not contain VERIFIED OFFLINE")
	}
}

func TestTruthGuardrailsAndNoPrivateOrMockClaims(t *testing.T) {
	_, page, eng := buildTestSite(t)
	combined := page + "\n" + eng

	if !strings.Contains(combined, "GenerateThresholdKey") {
		t.Error("combined site missing GenerateThresholdKey")
	}
	if !strings.Contains(strings.ToLower(combined), "trusted-dealer") {
		t.Error("combined site missing trusted-dealer disclosure")
	}
	stripped := dkgNegatedRE.ReplaceAllString(combined, "")
	if strings.Contains(stripped, "interactive multi-party DKG") {
		t.Error("combined site contains unnegated interactive multi-party DKG claim")
	}
	for _, required := range []string{
		"not yet received an independent third-party",
		"Mater is the sole direct module requirement",
	} {
		if !strings.Contains(combined, required) {
			t.Errorf("combined site missing %q", required)
		}
	}
	for _, forbidden := range forbiddenPublicTerms {
		if strings.Contains(combined, forbidden) {
			t.Errorf("combined site contains forbidden term %q", forbidden)
		}
	}
}

func TestArtifactExamples(t *testing.T) {
	_, page, _ := buildTestSite(t)

	artRE := regexp.MustCompile(`(?s)data-size="(\d+)" data-digest="([0-9a-f]+)".*?<textarea[^>]*>(.*?)</textarea>`)
	matches := artRE.FindAllStringSubmatch(page, -1)
	if len(matches) != 4 {
		t.Fatalf("found %d artifact examples, want 4", len(matches))
	}
	for i, m := range matches {
		size, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("artifact[%d] invalid size %q: %v", i, m[1], err)
		}
		payload := []byte(html.UnescapeString(m[3]))
		if len(payload) != size {
			t.Errorf("artifact[%d] len = %d, want %d", i, len(payload), size)
		}
		sum := sha256.Sum256(payload)
		if got := hex.EncodeToString(sum[:]); got != m[2] {
			t.Errorf("artifact[%d] sha256 = %s, want %s", i, got, m[2])
		}
	}
}

func TestFariCompiledStylesheetsPresentAndCopied(t *testing.T) {
	siteDir := realSiteDir(t)
	outDir, _, _ := buildTestSite(t)

	for _, stem := range fariStylesheets {
		fariPath := filepath.Join(siteDir, stem+".fari")
		srcCSSPath := filepath.Join(siteDir, stem+".css")
		distCSSPath := filepath.Join(outDir, stem+".css")

		fariBytes, err := os.ReadFile(fariPath)
		if err != nil || len(fariBytes) == 0 {
			t.Fatalf("missing or empty Fari stylesheet source %s", fariPath)
		}
		srcCSS, err := os.ReadFile(srcCSSPath)
		if err != nil || len(srcCSS) == 0 {
			t.Fatalf("missing or empty compiled CSS %s", srcCSSPath)
		}
		distCSS, err := os.ReadFile(distCSSPath)
		if err != nil {
			t.Fatalf("missing dist CSS %s: %v", distCSSPath, err)
		}
		if !bytes.Equal(srcCSS, distCSS) {
			t.Errorf("dist/%s.css differs from site/%s.css", stem, stem)
		}
	}
}

func TestIdentityWorldAssetsAndContracts(t *testing.T) {
	outDir, page, eng := buildTestSite(t)

	fontsIdx := strings.Index(page, "./fonts.css")
	tokensIdx := strings.Index(page, "./tokens.css")
	shellIdx := strings.Index(page, "./shell.css")
	idCSSIdx := strings.Index(page, "./identity.css")
	styleIdx := strings.Index(page, "./style.css")
	if !(fontsIdx >= 0 && fontsIdx < tokensIdx && tokensIdx < shellIdx && shellIdx < idCSSIdx && idCSSIdx < styleIdx) {
		t.Fatalf("unexpected stylesheet order (fonts=%d, tokens=%d, shell=%d, identity=%d, style=%d)", fontsIdx, tokensIdx, shellIdx, idCSSIdx, styleIdx)
	}
	for _, needle := range []string{
		`href="./favicon.svg`,
		`src="./identity.js`,
		`data-world="nexum"`,
		`id="cid-nexum-mount"`,
		`data-cid-mount="nexum"`,
		`data-cid-device="nexum"`,
		`Two witnesses required.`,
		`<noscript><div class="cid-noscript">`,
	} {
		if !strings.Contains(page, needle) {
			t.Errorf("index.html missing identity contract %q", needle)
		}
	}
	if !strings.Contains(eng, `href="./favicon.svg`) {
		t.Error("engineering.html missing ./favicon.svg link")
	}

	idCSSBytes, err := os.ReadFile(filepath.Join(outDir, "identity.css"))
	if err != nil {
		t.Fatal(err)
	}
	idCSS := strings.ToLower(string(idCSSBytes))
	for _, forbidden := range []string{"@import", "url("} {
		if strings.Contains(idCSS, forbidden) {
			t.Errorf("identity.css must not contain %q", forbidden)
		}
	}

	for _, tc := range []struct {
		name    string
		viewBox string
	}{
		{"favicon.svg", `viewBox="0 0 64 64"`},
		{"device-dark.svg", `viewBox="0 0 96 56"`},
		{"device-light.svg", `viewBox="0 0 96 56"`},
	} {
		raw, err := os.ReadFile(filepath.Join(outDir, tc.name))
		if err != nil {
			t.Fatalf("read %s: %v", tc.name, err)
		}
		text := string(raw)
		if !strings.Contains(text, tc.viewBox) {
			t.Errorf("%s missing %s", tc.name, tc.viewBox)
		}
		lower := strings.ToLower(text)
		for _, bad := range []string{"<script", "<foreignobject", "onclick=", "onload="} {
			if strings.Contains(lower, bad) {
				t.Errorf("%s contains disallowed %q", tc.name, bad)
			}
		}
	}
}

func TestCoordinationOutput(t *testing.T) {
	_, page, _ := buildTestSite(t)
	siteDir := realSiteDir(t)
	repoRoot := filepath.Dir(siteDir)

	sampleRE := regexp.MustCompile(`(?s)<details id="example-output".*?<pre><code>(.*?)</code>`)
	m := sampleRE.FindStringSubmatch(page)
	if len(m) < 2 {
		t.Fatal("missing #example-output code sample in index.html")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "run", "./examples/coordination")
	cmd.Dir = repoRoot
	// Read stdout alone: on a cold module cache go run reports downloads on
	// stderr, which would corrupt the JSON.
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go run ./examples/coordination failed: %v\n%s%s", err, out, stderr.String())
	}

	var wantJSON, gotJSON map[string]any
	if err := json.Unmarshal([]byte(m[1]), &wantJSON); err != nil {
		t.Fatalf("parse page sample JSON: %v", err)
	}
	if err := json.Unmarshal(out, &gotJSON); err != nil {
		t.Fatalf("parse coordination output JSON: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(wantJSON, gotJSON) {
		t.Fatalf("coordination output mismatch:\ngot:  %#v\nwant: %#v", gotJSON, wantJSON)
	}
	if gotJSON["decision"] != fixtureDecision {
		t.Fatalf("coordination decision = %v, want %q", gotJSON["decision"], fixtureDecision)
	}
}

func TestSiteValidationRejects(t *testing.T) {
	baseSite := realSiteDir(t)

	t.Run("missing_and_empty_asset", func(t *testing.T) {
		dir := cloneSiteDir(t, baseSite)
		if err := os.Remove(filepath.Join(dir, "site.js")); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"-check", "-site", dir}, io.Discard); err == nil || !strings.Contains(err.Error(), "site.js") {
			t.Fatalf("expected missing site.js error, got %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "site.js"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"-check", "-site", dir}, io.Discard); err == nil || !strings.Contains(err.Error(), "site.js") {
			t.Fatalf("expected empty site.js error, got %v", err)
		}
	})

	t.Run("missing_fari_source", func(t *testing.T) {
		dir := cloneSiteDir(t, baseSite)
		if err := os.Remove(filepath.Join(dir, "style.fari")); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"-check", "-site", dir}, io.Discard); err == nil || !strings.Contains(err.Error(), "style.fari") {
			t.Fatalf("expected missing style.fari error, got %v", err)
		}
	})

	t.Run("invalid_vercel_json", func(t *testing.T) {
		dir := cloneSiteDir(t, baseSite)
		if err := os.WriteFile(filepath.Join(dir, "vercel.json"), []byte("{bad"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"-check", "-site", dir}, io.Discard); err == nil {
			t.Fatal("expected vercel.json parse error")
		}
	})

	t.Run("missing_placeholder", func(t *testing.T) {
		dir := cloneSiteDir(t, baseSite)
		idxPath := filepath.Join(dir, "index.html")
		raw, err := os.ReadFile(idxPath)
		if err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(string(raw), "{{WIRES}}", "", 1)
		if err := os.WriteFile(idxPath, []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"-check", "-site", dir}, io.Discard); err == nil || !strings.Contains(err.Error(), "WIRES") {
			t.Fatalf("expected missing WIRES placeholder error, got %v", err)
		}
	})

	t.Run("dirty_output_directory", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "dist")
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, "stray.txt"), []byte("nope"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"-site", baseSite, "-out", outDir}, io.Discard); err == nil || !strings.Contains(err.Error(), "clean output directory") {
			t.Fatalf("expected dirty output directory error, got %v", err)
		}
	})

	t.Run("duplicate_id_rejected", func(t *testing.T) {
		dir := cloneSiteDir(t, baseSite)
		engPath := filepath.Join(dir, "engineering.html")
		raw, err := os.ReadFile(engPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(engPath, append(raw, []byte(`<div id="stepper"></div>`)...), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"-check", "-site", dir}, io.Discard); err == nil || !strings.Contains(err.Error(), "duplicate id") {
			t.Fatalf("expected duplicate id error, got %v", err)
		}
	})

	t.Run("cli_errors", func(t *testing.T) {
		for _, args := range [][]string{
			{"-bogus"},
			{"extra-arg"},
			{"-site", t.TempDir()},
		} {
			if err := run(args, io.Discard); err == nil {
				t.Errorf("expected error for args %v", args)
			}
		}
	})
}
