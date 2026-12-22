// Command site builds and verifies the static Nexum documentation site.
// Zero third-party packages and no network access required.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const sourceURL = "https://github.com/WillBeebe/nexum/tree/v3.5.0"

// Fixed public fixtures from examples/coordination, never runtime observations.
const (
	fixturePatch    = `{"max_attempts":3}`
	fixtureWindow   = "Monday 16:00 UTC"
	fixtureSafety   = "No rollback snapshot is referenced in staging"
	fixtureDecision = "Hold " + fixtureWindow + " release until rollback readiness is independently verified"
)

var assets = []string{
	"style.css",
	"identity.css",
	"site.js",
	"identity.js",
	"agents.md",
	"favicon.svg",
	"favicon.png",
	"favicon.ico",
	"device-dark.svg",
	"device-light.svg",
	"vercel.json",
	"engineering.html",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"ecosystem.js",
}

var textAssets = []string{
	"index.html",
	"engineering.html",
	"style.css",
	"identity.css",
	"site.js",
	"identity.js",
	"favicon.svg",
	"device-dark.svg",
	"device-light.svg",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"ecosystem.js",
	"agents.md",
	"vercel.json",
}

var fariStylesheets = []string{
	"tokens",
	"shell",
	"blueprint",
	"style",
}

var forbiddenPublicTerms = []string{
	"~/repos/",
	"/tmp/",
	"Board #",
	"Catena/nexum/",
	"SOURCE VERIFIED",
	"CUSTODY VERIFIED",
	"fairi.fyi",
	"8440b9a",
	"zero external dependencies",
}

var (
	placeholderRE = regexp.MustCompile(`\{\{[A-Z_]+\}\}|v2-kit\.`)
	htmlIDRE      = regexp.MustCompile(`\bid="([^"]+)"`)
	ecoNavRE      = regexp.MustCompile(`(?s)<nav class="network" aria-label="Catena ecosystem">(.*?)</nav>`)
	ecoLinkRE     = regexp.MustCompile(`>([^<]+)</a>`)
	engBodyRE     = regexp.MustCompile(`<body\b[^>]*data-root="\."[^>]*data-project="nexum"[^>]*data-page="engineering"`)
	dkgNegatedRE  = regexp.MustCompile(`(?i)(?:not|rather than)\s+interactive multi-party DKG`)
	htmlEscaper   = strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&#x27;",
	)
)

type step struct {
	key      string
	label    string
	state    string
	title    string
	summary  string
	detail   string
	api      string
	field    string
	value    string
	slot     string
	artifact string
}

var steps = []step{
	{
		key:     "plan",
		label:   "Release plan",
		state:   "Signed",
		title:   "One goal, three tasks",
		summary: "Check the patch, find a shared window and verify that staging can roll back.",
		detail:  "The planner signs a goal and adds three independent tasks. Each task names its required output and acceptance criteria. A worker must hold the current lease to finalize its result.",
		api:     "GoalSpec · TaskSpec",
		field:   "Required checks",
		value:   "Patch, window, rollback",
	},
	{
		key:      "patch",
		label:    "Retry policy",
		state:    "Accepted",
		title:    "The replacement worker passes review",
		summary:  "The first worker lost its lease. Only the new attempt can supply the reviewed retry policy.",
		detail:   "The first worker tries to finalize after losing the lease. Finalize rejects that stale claim. A witness checks the replacement’s configuration against the allowed range of one to three attempts.",
		api:      "CoordinationStore.Finalize",
		field:    "Stale claim",
		value:    "ErrTaskStale",
		slot:     "config",
		artifact: fixturePatch,
	},
	{
		key:      "window",
		label:    "Release window",
		state:    "Accepted",
		title:    "Both teams can release on Monday",
		summary:  "The two schedules overlap at 16:00 UTC. A witness checks the proposed window against both.",
		detail:   "The worker tries three candidate times. The witness checks the returned bytes and confirms that both schedules include Monday at 16:00 UTC. The team can use this time in its recommendation.",
		api:      "WitnessReview",
		field:    "Matches",
		value:    "2 of 2 schedules",
		slot:     "window",
		artifact: fixtureWindow,
	},
	{
		key:      "safety",
		label:    "Rollback check",
		state:    "Incomplete",
		title:    "Rollback readiness is still unknown",
		summary:  "The review deadline passed. The observation survives, but it cannot authorize deployment.",
		detail:   "Staging references no rollback snapshot. The required witness is unavailable at the return deadline. The planner closes the attempt as incomplete. A task requiring accepted safety evidence cannot start.",
		api:      "IncompleteReturn",
		field:    "Deployment dependency",
		value:    "Blocked",
		slot:     "observation",
		artifact: fixtureSafety,
	},
	{
		key:      "decision",
		label:    "Decision",
		state:    "Hold",
		title:    "Hold the release",
		summary:  "Two checks passed. Rollback readiness still needs an independent review.",
		detail:   "A separate task explicitly accepts the incomplete observation as input. It verifies all three handoffs and recommends holding the release. The witness approves that recommendation. No deployment runs.",
		api:      "VerifyTaskHandoff",
		field:    "Accepted output",
		value:    "Recommendation · 3 verified handoffs",
		slot:     "recommendation",
		artifact: fixtureDecision,
	},
}

type options struct {
	check    bool
	siteRoot string
	outDir   string
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "nexum-site:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("nexum-site", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opt options
	fs.BoolVar(&opt.check, "check", false, "verify assets, templates, vercel.json, and surface contracts without writing dist/")
	fs.StringVar(&opt.siteRoot, "site", "", "path to site directory (default: auto-detected site/)")
	fs.StringVar(&opt.outDir, "out", "", "output directory for built assets (default: <site>/dist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	root, err := resolveSiteRoot(opt.siteRoot)
	if err != nil {
		return err
	}
	opt.siteRoot = root
	if opt.outDir == "" {
		opt.outDir = filepath.Join(root, "dist")
	}
	return execute(opt, stdout)
}

func resolveSiteRoot(explicit string) (string, error) {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", err
		}
		if !isSiteRoot(abs) {
			return "", fmt.Errorf("not a Nexum site root: %s", abs)
		}
		return abs, nil
	}
	cwd, err := os.Getwd()
	if err == nil {
		for _, cand := range []string{
			cwd,
			filepath.Join(cwd, "site"),
			filepath.Join(cwd, "..", "site"),
		} {
			if isSiteRoot(cand) {
				return filepath.Abs(cand)
			}
		}
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		for _, cand := range []string{
			exeDir,
			filepath.Join(exeDir, "site"),
			filepath.Join(exeDir, "..", "site"),
		} {
			if isSiteRoot(cand) {
				return filepath.Abs(cand)
			}
		}
	}
	return "", errors.New("cannot locate Nexum site directory; pass -site <dir>")
}

func isSiteRoot(dir string) bool {
	for _, probe := range []string{"index.html", "agents.md", "vercel.json", "engineering.html"} {
		info, err := os.Stat(filepath.Join(dir, probe))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func execute(opt options, stdout io.Writer) error {
	if err := checkAssetsPresent(opt.siteRoot); err != nil {
		return err
	}
	if err := checkVercelJSON(opt.siteRoot); err != nil {
		return err
	}
	page, err := renderIndex(opt.siteRoot)
	if err != nil {
		return err
	}
	if err := checkSurfaces(opt.siteRoot, page); err != nil {
		return err
	}
	totalFiles := len(assets) + 1 // index.html + copied assets
	if opt.check {
		_, err := fmt.Fprintf(stdout, "OK (%d assets verified)\n", totalFiles)
		return err
	}
	if err := writeDist(opt.siteRoot, opt.outDir, page); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Built %s (%d assets)\n", opt.outDir, totalFiles)
	return err
}

func checkAssetsPresent(root string) error {
	var missing []string
	for _, name := range append([]string{"index.html"}, assets...) {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil || info.IsDir() || info.Size() == 0 {
			missing = append(missing, name)
		}
	}
	for _, stem := range fariStylesheets {
		name := stem + ".fari"
		info, err := os.Stat(filepath.Join(root, name))
		if err != nil || info.IsDir() || info.Size() == 0 {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing or empty site assets: %s", strings.Join(missing, ", "))
	}
	return nil
}

func checkVercelJSON(root string) error {
	raw, err := os.ReadFile(filepath.Join(root, "vercel.json"))
	if err != nil {
		return err
	}
	if !utf8.Valid(raw) {
		return errors.New("vercel.json is not valid UTF-8")
	}
	var doc struct {
		Redirects []struct {
			Source string `json:"source"`
		} `json:"redirects"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("invalid vercel.json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data in vercel.json")
	}
	if len(doc.Redirects) == 0 || doc.Redirects[0].Source != "/nectere" {
		return errors.New("vercel.json missing expected /nectere redirect")
	}
	return nil
}

func renderRecords() string {
	var b strings.Builder
	for i, s := range steps {
		artifact := ""
		if s.artifact != "" {
			data := []byte(s.artifact)
			sum := sha256.Sum256(data)
			digest := hex.EncodeToString(sum[:])
			rows := 1
			if len(data) > 35 {
				rows = 2
			}
			artifact = fmt.Sprintf(`
              <div class="artifact" data-size="%d" data-digest="%s">
                <label for="bytes-%s">Output · %s</label>
                <textarea id="bytes-%s" rows="%d" spellcheck="false"
                  maxlength="2048" aria-describedby="byte-help">%s</textarea>
                <div class="hash">SHA-256 · %d bytes <code>%s</code></div>
                <div class="check actions interactive">
                  <button class="small" type="button" data-check>Check bytes</button>
                  <button class="plain" type="button" data-reset>Reset</button>
                  <span role="status"></span>
                </div>
              </div>`,
				len(data), digest,
				s.key, s.slot,
				s.key, rows, htmlEscaper.Replace(s.artifact),
				len(data), digest,
			)
		}
		fmt.Fprintf(&b, `
          <article id="record-%s" data-record="%s">
            <div class="between"><span class="eyebrow">Record 0%d / 05</span>
              <span class="status %s">%s</span></div>
            <h2>%s</h2><p>%s</p>
            <dl><dt>Go API</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl>
            %s
          </article>`,
			s.key, s.key,
			i+1,
			s.key, s.state,
			s.title, s.detail,
			s.api, s.field, s.value,
			artifact,
		)
	}
	return b.String()
}

func renderWires() string {
	// The three bundles share two endpoints. Their centers align with the
	// task buttons for every panel width through the SVG coordinate system.
	type branch struct {
		y    int
		name string
	}
	branches := []branch{
		{58, "patch"},
		{160, "window"},
		{262, "safety"},
	}
	var b strings.Builder
	for _, br := range branches {
		fmt.Fprintf(&b, `<g class="branch %s">`, br.name)
		for i := -10; i <= 10; i++ {
			spread := i * 4
			opacity := ".28"
			if i == 0 {
				opacity = ".82"
			}
			fmt.Fprintf(&b,
				`<path d="M 0 160 C 156 %d 185 %d 378 %d M 622 %d C 815 %d 844 %d 1000 160" opacity="%s"/>`,
				160+spread, br.y-spread, br.y,
				br.y, br.y+spread, 160-spread,
				opacity,
			)
		}
		b.WriteString("</g>")
	}
	return b.String()
}

func renderEngraving() string {
	// A family of rounded, interlocking diamonds for the guide.
	type diamond struct {
		x     int
		color string
	}
	diamonds := []diamond{
		{189, "violet"},
		{323, "jade"},
	}
	var b strings.Builder
	for _, d := range diamonds {
		fmt.Fprintf(&b, `<g class="%s">`, d.color)
		for i := 0; i < 27; i++ {
			r := float64(152 - i*3)
			fmt.Fprintf(&b,
				`<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%.1f" transform="translate(%d 160) rotate(%.2f)"/>`,
				-r*0.70, -r*0.70, r*1.4, r*1.4, r*0.28, d.x, 45+float64(i)*1.85,
			)
		}
		b.WriteString("</g>")
	}
	return b.String()
}

func renderTimeline() string {
	var b strings.Builder
	for _, s := range steps {
		fmt.Fprintf(&b, `<a href="#inspector/%s" data-step="%s"><i></i><span>%s<small>%s</small></span></a>`,
			s.key, s.key, s.label, s.state)
	}
	return b.String()
}

func renderCaptions() string {
	var b strings.Builder
	for _, s := range steps {
		fmt.Fprintf(&b, `<p data-caption="%s"><strong>%s.</strong> %s</p>`,
			s.key, s.title, s.summary)
	}
	return b.String()
}

func renderIndex(root string) (string, error) {
	rawPage, err := os.ReadFile(filepath.Join(root, "index.html"))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(rawPage) {
		return "", errors.New("index.html is not valid UTF-8")
	}
	rawAgents, err := os.ReadFile(filepath.Join(root, "agents.md"))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(rawAgents) {
		return "", errors.New("agents.md is not valid UTF-8")
	}

	replacements := []struct {
		name    string
		content string
	}{
		{"WIRES", renderWires()},
		{"ENGRAVING", renderEngraving()},
		{"RECORDS", renderRecords()},
		{"AGENT_INSTRUCTIONS", htmlEscaper.Replace(string(rawAgents))},
		{"TIMELINE", renderTimeline()},
		{"CAPTIONS", renderCaptions()},
		{"SOURCE", sourceURL},
	}

	page := string(rawPage)
	for _, r := range replacements {
		marker := "{{" + r.name + "}}"
		if strings.Count(page, marker) != 1 {
			return "", fmt.Errorf("expected one %s placeholder", r.name)
		}
		page = strings.Replace(page, marker, r.content, 1)
	}
	return page, nil
}

func checkSurfaces(root, renderedIndex string) error {
	for _, name := range textAssets {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		if !utf8.Valid(raw) {
			return fmt.Errorf("%s is not valid UTF-8", name)
		}
	}

	engRaw, err := os.ReadFile(filepath.Join(root, "engineering.html"))
	if err != nil {
		return err
	}
	eng := string(engRaw)

	if strings.Contains(renderedIndex, "nexum/v2/") {
		return errors.New("index.html contains stale nexum/v2/ reference")
	}
	if placeholderRE.MatchString(renderedIndex) {
		return errors.New("index.html contains unresolved template placeholder or v2-kit reference")
	}

	for _, htmlDoc := range []struct {
		name string
		body string
	}{
		{"index.html", renderedIndex},
		{"engineering.html", eng},
	} {
		seen := make(map[string]struct{})
		for _, m := range htmlIDRE.FindAllStringSubmatch(htmlDoc.body, -1) {
			if _, dup := seen[m[1]]; dup {
				return fmt.Errorf("duplicate id %q in %s", m[1], htmlDoc.name)
			}
			seen[m[1]] = struct{}{}
		}
	}

	railMatch := ecoNavRE.FindStringSubmatch(renderedIndex)
	if len(railMatch) < 2 {
		return errors.New("index.html missing Catena ecosystem nav rail")
	}
	var railLabels []string
	for _, m := range ecoLinkRE.FindAllStringSubmatch(railMatch[1], -1) {
		railLabels = append(railLabels, m[1])
	}
	wantRail := []string{"Catena", "Nectere", "Cogitamus", "Fari", "Comlink", "Nexum", "Memoria", "Eventum"}
	if strings.Join(railLabels, ",") != strings.Join(wantRail, ",") {
		return fmt.Errorf("index.html ecosystem rail labels %v != %v", railLabels, wantRail)
	}

	for _, required := range []string{
		`./tokens.css`,
		`./shell.css`,
		`./blueprint.css`,
		`./ecosystem.js`,
		`href="./index.html"`,
		`data-bp-id="cat-nex-001"`,
		`data-bp-id="cat-nex-002"`,
		`data-bp-id="cat-nex-003"`,
		`data-bp-id="cat-nex-004"`,
	} {
		if !strings.Contains(eng, required) {
			return fmt.Errorf("engineering.html missing required contract: %s", required)
		}
	}
	if !engBodyRE.MatchString(eng) {
		return errors.New("engineering.html body missing data-root/data-project/data-page attributes")
	}
	for _, disallowed := range []string{"../shared/", `id="agent-brief"`, "data-eco-brief-open", "VERIFIED OFFLINE"} {
		if strings.Contains(eng, disallowed) {
			return fmt.Errorf("engineering.html contains disallowed reference: %s", disallowed)
		}
	}

	combined := renderedIndex + "\n" + eng
	stripped := dkgNegatedRE.ReplaceAllString(combined, "")
	if strings.Contains(stripped, "interactive multi-party DKG") {
		return errors.New("site contains unnegated interactive multi-party DKG claim")
	}
	for _, forbidden := range forbiddenPublicTerms {
		if strings.Contains(combined, forbidden) {
			return fmt.Errorf("forbidden public site reference %q found", forbidden)
		}
	}
	return nil
}

func writeDist(root, outDir, page string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	allowed := make(map[string]struct{}, len(assets)+1)
	allowed["index.html"] = struct{}{}
	for _, name := range assets {
		allowed[name] = struct{}{}
	}

	entries, err := os.ReadDir(outDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, ok := allowed[entry.Name()]; !ok || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("use a clean output directory for the static site")
		}
	}

	if err := os.WriteFile(filepath.Join(outDir, "index.html"), []byte(page), 0o644); err != nil {
		return err
	}
	for _, name := range assets {
		rel := filepath.FromSlash(name)
		if err := copyFile(filepath.Join(root, rel), filepath.Join(outDir, rel)); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
