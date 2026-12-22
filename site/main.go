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

const sourceURL = "https://github.com/WillBeebe/nexum/tree/v3.7.0"

// Fixed public fixtures from examples/coordination, never runtime observations.
const (
	fixturePatch    = `{"max_attempts":3}`
	fixtureWindow   = "Monday 16:00 UTC"
	fixtureSafety   = "No rollback snapshot is referenced in staging"
	fixtureDecision = "Hold " + fixtureWindow + " release until rollback readiness is independently verified"
)

var assets = []string{
	"fonts.css",
	"fonts/cinzel.woff2",
	"fonts/cinzel-OFL.txt",
	"fonts/instrument-sans.woff2",
	"fonts/instrument-sans-OFL.txt",
	"fonts/ibm-plex-mono-400.woff2",
	"fonts/ibm-plex-mono-500.woff2",
	"fonts/ibm-plex-mono-600.woff2",
	"fonts/ibm-plex-mono-OFL.txt",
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
	"fonts.css",
	"fonts/cinzel-OFL.txt",
	"fonts/instrument-sans-OFL.txt",
	"fonts/ibm-plex-mono-OFL.txt",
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
	"identity",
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
	ecoNavRE      = regexp.MustCompile(`(?s)<nav class="top" aria-label="Catena ecosystem">(.*?)</nav>`)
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
		title:   "One goal, three jobs",
		summary: "Check the retry setting, find a time that suits both teams, and make sure the release can be undone.",
		detail:  "The planner signs the goal and lists three separate jobs. Each one says what it has to produce and how it will be judged.",
		api:     "GoalSpec, TaskSpec",
		field:   "Checks it asks for",
		value:   "Retry setting, time, rollback",
	},
	{
		key:      "patch",
		label:    "Retry setting",
		state:    "Accepted",
		title:    "The replacement worker passes",
		summary:  "The first worker ran out of time and lost the job. Only its replacement’s answer counts.",
		detail:   "The first worker tries to hand in its result after losing the job, and Nexum turns it away. A witness then checks the replacement’s setting against the allowed range, one to three attempts.",
		api:      "CoordinationStore.Finalize",
		field:    "The late result",
		value:    "Refused",
		slot:     "The setting it handed in",
		artifact: fixturePatch,
	},
	{
		key:      "window",
		label:    "Release time",
		state:    "Accepted",
		title:    "Both teams are free on Monday",
		summary:  "Their schedules overlap at 16:00 UTC, and a witness checked both.",
		detail:   "The worker tries three possible times. The witness checks its answer and confirms that both schedules include Monday at 16:00 UTC.",
		api:      "GradedReview",
		field:    "Schedules that agree",
		value:    "2 of 2",
		slot:     "The time it handed in",
		artifact: fixtureWindow,
	},
	{
		key:      "safety",
		label:    "Rollback check",
		state:    "Incomplete",
		title:    "Nobody knows if it can be undone",
		summary:  "The deadline passed without a witness. What was found is kept, but it can’t clear the release.",
		detail:   "The test system has no saved copy to go back to, and the witness who should review that isn’t available before the deadline. The job closes as incomplete, so nothing that needs it to pass can start.",
		api:      "TaskIncomplete",
		field:    "The release",
		value:    "Blocked",
		slot:     "What it found",
		artifact: fixtureSafety,
	},
	{
		key:      "decision",
		label:    "Decision",
		state:    "Hold",
		title:    "Hold the release",
		summary:  "Two checks passed. Nobody has confirmed the rollback, so the release waits.",
		detail:   "A separate job reads all three results, including the unfinished one, and advises waiting. Its witness agrees. Nothing is deployed.",
		api:      "VerifyTaskHandoffV3",
		field:    "Handoffs it checked",
		value:    "3",
		slot:     "The advice",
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
	for _, s := range steps {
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
                <label for="bytes-%s">%s</label>
                <textarea id="bytes-%s" rows="%d" spellcheck="false"
                  maxlength="2048" aria-describedby="byte-help">%s</textarea>
                <div class="hash">Its fingerprint (SHA-256, from %d bytes) <code>%s</code></div>
                <div class="check actions interactive">
                  <button class="small" type="button" data-check>Check it</button>
                  <button class="plain" type="button" data-reset>Put it back</button>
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
            <h3>%s</h3>
            <p>%s</p>
            <dl><dt>How it ended</dt><dd class="status %s">%s</dd><dt>%s</dt><dd>%s</dd><dt>In the code</dt><dd><code>%s</code></dd></dl>
            %s
          </article>`,
			s.key, s.key,
			s.title, s.detail,
			s.key, s.state,
			s.field, s.value,
			s.api,
			artifact,
		)
	}
	return b.String()
}

func renderWires() string {
	// Three bundles of thread run from the plan seal to the check seals, then
	// from the checks to the decision seal. The SVG stretches with the panel.
	type branch struct {
		y    int
		name string
	}
	branches := []branch{
		{53, "patch"},
		{160, "window"},
		{267, "safety"},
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
				`<path d="M 190 160 C 235 %d 245 %d 288 %d M 640 %d C 715 %d 740 %d 810 160" opacity="%s"/>`,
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
		fmt.Fprintf(&b, `<a href="#inspector/%s" data-step="%s"><b>%s</b><small>%s</small></a>`,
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
	wantRail := []string{"Nexum", "Catena", "Nectere", "Cogitamus", "Fari", "Comlink", "Memoria", "Eventum", "Overview", "Engineering", "README"}
	if strings.Join(railLabels, ",") != strings.Join(wantRail, ",") {
		return fmt.Errorf("index.html ecosystem rail labels %v != %v", railLabels, wantRail)
	}

	for _, required := range []string{
		`./fonts.css`,
		`./tokens.css`,
		`./shell.css`,
		`./blueprint.css`,
		`./identity.css`,
		`./ecosystem.js`,
		`href="./index.html"`,
		`data-bp-id="cat-nex-001"`,
		`data-bp-id="cat-nex-002"`,
		`data-bp-id="cat-nex-003"`,
		`data-bp-id="cat-nex-004"`,
		`id="loop"`,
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

	allowed := make(map[string]struct{}, len(assets)+2)
	allowed["index.html"] = struct{}{}
	allowedFonts := make(map[string]struct{})
	for _, name := range assets {
		if strings.HasPrefix(name, "fonts/") {
			allowed["fonts"] = struct{}{}
			allowedFonts[strings.TrimPrefix(name, "fonts/")] = struct{}{}
		} else {
			allowed[name] = struct{}{}
		}
	}

	entries, err := os.ReadDir(outDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, ok := allowed[entry.Name()]; !ok || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("use a clean output directory for the static site")
		}
		if entry.Name() == "fonts" {
			if !entry.IsDir() {
				return errors.New("use a clean output directory for the static site")
			}
			fontEntries, err := os.ReadDir(filepath.Join(outDir, "fonts"))
			if err != nil {
				return err
			}
			for _, fe := range fontEntries {
				if _, ok := allowedFonts[fe.Name()]; !ok || fe.Type()&os.ModeSymlink != 0 || fe.IsDir() {
					return errors.New("use a clean output directory for the static site")
				}
			}
		}
	}

	if err := os.WriteFile(filepath.Join(outDir, "index.html"), []byte(page), 0o644); err != nil {
		return err
	}
	for _, name := range assets {
		rel := filepath.FromSlash(name)
		dst := filepath.Join(outDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := copyFile(filepath.Join(root, rel), dst); err != nil {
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
