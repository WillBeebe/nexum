package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 840 176"><defs><linearGradient id="g1"/></defs><rect id="bg" fill="url(#g1)" width="840" height="176"/></svg>`

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func setupValidSite(t *testing.T) (siteRoot, repoRoot string) {
	t.Helper()
	base := t.TempDir()
	siteRoot = filepath.Join(base, "dist")
	repoRoot = filepath.Join(base, "repo")

	writeFile(t, filepath.Join(siteRoot, "index.html"),
		`<!doctype html><html lang="en"><head><link rel="stylesheet" href="tokens.css"></head>`+
			`<body><a href="engineering.html">Eng</a><a href="https://example.com">Ext</a>`+
			`<script src="/_vercel/insights/script.js"></script>`+
			`<script id="guides-data" type="application/json">{"alias":"Luna"}</script>`+
			`<p>Path /tmp/nx-<uid>/ok &amp; &mdash; &semi; &not; works</p></body></html>`)
	writeFile(t, filepath.Join(siteRoot, "engineering.html"),
		`<!doctype html><html><body><h1 id="arch">Arch</h1><a href="#arch">Jump</a>`+
			`<svg><defs><marker id="m1"/></defs><path style="marker-end:url(#m1)"/></svg></body></html>`)
	writeFile(t, filepath.Join(siteRoot, "tokens.css"), ":root{}")
	writeFile(t, filepath.Join(siteRoot, "shell.css"), "body{}")
	writeFile(t, filepath.Join(siteRoot, "blueprint.css"), ".bp{}")
	writeFile(t, filepath.Join(siteRoot, "ecosystem.js"), "console.log('ok');")

	writeFile(t, filepath.Join(repoRoot, "README.md"),
		"# Nexum\n<picture><source srcset=\"assets/plate-dark.svg\"><img src=\"./assets/plate-light.svg\"></picture>\n")
	writeFile(t, filepath.Join(repoRoot, "assets", "plate-light.svg"), validSVG)
	writeFile(t, filepath.Join(repoRoot, "assets", "plate-dark.svg"), validSVG)
	return siteRoot, repoRoot
}

func TestAuditValidSite(t *testing.T) {
	siteRoot, repoRoot := setupValidSite(t)
	var out, errBuf bytes.Buffer
	rc := run([]string{siteRoot, "--repo", repoRoot}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("expected rc=0, got %d; stderr=%q", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "Checked public pages, links and README plates.") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
}

func TestPrivateCopyDetection(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"allowed_tmp_placeholder", "use /tmp/nx-<uid>/sock", false},
		{"allowed_tmp_placeholder_case", "use /TMP/NX-<UID>/sock", false},
		{"disallowed_tmp", "saved in /tmp/secret/file", true},
		{"disallowed_users", "path /Users/alice/work", true},
		{"disallowed_home", "path /usr/local/google/home/alice", true},
		{"disallowed_repos", "see ~/repos/nexum", true},
		{"disallowed_name", "talk to Elora", true},
		{"disallowed_luna_editorial", "say hi to Luna", true},
		{"allowed_luna_in_guides_data", `<script id="guides-data" type="application/json">{"model":"Luna"}</script><p>clean</p>`, false},
		{"disallowed_comlink_client", "https://github.com/WillBeebe/comlink-client/tree/main", true},
		{"disallowed_roadmap", "github.com/WillBeebe/nexum/blob/main/docs/ECOSYSTEM_ROADMAP.md", true},
		{"clean_public", "Nexum v3 protocol documentation", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := privateCopy(tc.text); got != tc.want {
				t.Fatalf("privateCopy(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

func TestCheckPageIssues(t *testing.T) {
	siteRoot, repoRoot := setupValidSite(t)
	writeFile(t, filepath.Join(siteRoot, "engineering.html"),
		`<!doctype html><html><body>`+
			`<div id="dup">1</div><div id="dup">2</div>`+
			`<a href="#missing-anchor">Bad hash</a>`+
			`<a href="missing.html">Bad local</a>`+
			`<a href="../outside.html">Escape</a>`+
			`<p>&notarealentity; &amp; /Users/dev</p>`+
			`<svg><path fill="url(#no-such-grad)"/></svg>`+
			`</body></html>`)

	issues, err := audit(siteRoot, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(issues, "\n")
	for _, want := range []string{
		"engineering.html: private, stale or prototype reference",
		"engineering.html: unknown HTML entity &notarealentity;",
		"engineering.html: duplicate id: dup",
		"engineering.html: unknown SVG paint or marker id: no-such-grad",
		"engineering.html: missing target: #missing-anchor",
		"engineering.html: unpublished local link: missing.html",
		"engineering.html: unpublished local link: ../outside.html",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected issue %q in:\n%s", want, joined)
		}
	}
}

func TestCheckBannerSecurityAndDimensions(t *testing.T) {
	siteRoot, repoRoot := setupValidSite(t)
	badSVG := `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 100 100">` +
		`<g id="a"/><g id="a"/><script>alert(1)</script>` +
		`<image onclick="x()" xlink:href="https://evil.example/x.png"/>` +
		`<style>@import url(https://evil.example/a.css);</style></svg>`
	writeFile(t, filepath.Join(repoRoot, "assets", "plate-light.svg"), badSVG)

	issues, err := audit(siteRoot, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(issues, "\n")
	for _, want := range []string{
		"assets/plate-light.svg: expected an 840 × 176 SVG",
		"assets/plate-light.svg: duplicate SVG id",
		"assets/plate-light.svg: active SVG content",
		"assets/plate-light.svg: active or external SVG attribute",
		"assets/plate-light.svg: private or external SVG reference",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected issue %q in:\n%s", want, joined)
		}
	}
}

func TestCollectionCountCheckAndMissingAssets(t *testing.T) {
	siteRoot, repoRoot := setupValidSite(t)
	if err := os.Remove(filepath.Join(siteRoot, "ecosystem.js")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repoRoot, "collection.json"), `{"components":[{"id":"a"},{"id":"b"}]}`)
	writeFile(t, filepath.Join(repoRoot, "README.md"),
		"# Catena has 5 Catena components\n<img src=\"assets/plate-light.svg\"><img src=\"assets/plate-dark.svg\">\n")

	issues, err := audit(siteRoot, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(issues, "\n")
	if !strings.Contains(joined, "missing published asset: ecosystem.js") {
		t.Errorf("expected missing asset error in:\n%s", joined)
	}
	if !strings.Contains(joined, "README.md: catalog has 2 components, not 5") {
		t.Errorf("expected catalog count mismatch in:\n%s", joined)
	}
}

func TestCLIArgParsingVariants(t *testing.T) {
	siteRoot, repoRoot := setupValidSite(t)
	var out, errBuf bytes.Buffer
	if rc := run([]string{"--repo=" + repoRoot, siteRoot}, &out, &errBuf); rc != 0 {
		t.Fatalf("flag-before-pos failed: rc=%d stderr=%q", rc, errBuf.String())
	}
	if rc := run([]string{}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected rc=2 on missing args, got %d", rc)
	}
}
