// Offline checks for built sites and their GitHub plates. Maintained in WillBeebe/catena.
package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	privateMainRe = regexp.MustCompile(
		`(?i)~/repos/|/usr/local/[^/]+/home/|/Users/|\b(?:Elora|Hestia|23 Mothers)\b` +
			`|fairi\.fyi|ecosystem-mocks|DESIGN_SYSTEM\.md|_research/|(?:https?://)?github\.com/WillBeebe/` +
			`(?:comlink-client(?:/|\b)|nexum/blob/main/docs/ECOSYSTEM_ROADMAP\.md)`,
	)
	tmpRefRe         = regexp.MustCompile(`(?i)/tmp/`)
	guidesDataRe     = regexp.MustCompile(`(?s)<script id="guides-data" type="application/json">.*?</script>`)
	lunaRe           = regexp.MustCompile(`(?i)\bLuna\b`)
	svgURLFragRe     = regexp.MustCompile(`url\(['"]?#([^'")]+)`)
	svgExternalRefRe = regexp.MustCompile(`(?i)@import|url\(\s*['"]?[a-z]`)
	entityRefRe      = regexp.MustCompile(`&([a-zA-Z][-.a-zA-Z0-9]*);`)
	catalogCountRe   = regexp.MustCompile(`(?i)\b(\d+) (?:cataloged(?: components|:)|Catena components|collection components)`)
	lightPlateRe     = regexp.MustCompile(`(?:srcset|src)="(?:\./)?(assets/[^" ]+-light\.svg)"`)
	darkPlateRe      = regexp.MustCompile(`(?:srcset|src)="(?:\./)?(assets/[^" ]+-dark\.svg)"`)
)

var requiredAssets = []string{
	"index.html",
	"engineering.html",
	"tokens.css",
	"shell.css",
	"blueprint.css",
	"ecosystem.js",
}

func hasPrivateTmpRef(text string) bool {
	locs := tmpRefRe.FindAllStringIndex(text, -1)
	const allowedSuffix = "nx-<uid>/"
	for _, loc := range locs {
		rest := text[loc[1]:]
		if len(rest) >= len(allowedSuffix) && strings.EqualFold(rest[:len(allowedSuffix)], allowedSuffix) {
			continue
		}
		return true
	}
	return false
}

func privateCopy(text string) bool {
	if privateMainRe.MatchString(text) || hasPrivateTmpRef(text) {
		return true
	}
	// Catena embeds the exact published guide bundle (including model aliases).
	// Those aliases are data, not characters in an example. Site tests separately
	// compare the embedded guide JSON to the checked release bundle.
	editorial := guidesDataRe.ReplaceAllString(text, "")
	return lunaRe.MatchString(editorial)
}

type parsedPage struct {
	ids             map[string]int
	idOrder         []string
	links           []string
	invalidEntities map[string]struct{}
}

func parsePage(text string) *parsedPage {
	p := &parsedPage{
		ids:             make(map[string]int),
		invalidEntities: make(map[string]struct{}),
	}
	i := 0
	n := len(text)
	for i < n {
		if text[i] == '<' {
			// HTML comment
			if strings.HasPrefix(text[i:], "<!--") {
				end := strings.Index(text[i+4:], "-->")
				if end < 0 {
					break
				}
				i += 4 + end + 3
				continue
			}
			// Declaration or processing instruction
			if i+1 < n && (text[i+1] == '!' || text[i+1] == '?') {
				end := strings.IndexByte(text[i+2:], '>')
				if end < 0 {
					break
				}
				i += 2 + end + 1
				continue
			}
			// End tag
			if i+1 < n && text[i+1] == '/' {
				end := strings.IndexByte(text[i+2:], '>')
				if end < 0 {
					break
				}
				i += 2 + end + 1
				continue
			}
			// Start tag
			if i+1 < n && isASCIIAlpha(text[i+1]) {
				tagName, attrs, nextIdx := parseStartTag(text, i)
				for _, attr := range attrs {
					switch attr.name {
					case "id":
						if _, seen := p.ids[attr.value]; !seen {
							p.idOrder = append(p.idOrder, attr.value)
						}
						p.ids[attr.value]++
					case "src", "href", "poster":
						if attr.value != "" {
							p.links = append(p.links, attr.value)
						}
					}
				}
				i = nextIdx
				// Skip raw text elements (script, style) like Python's HTMLParser.
				if tagName == "script" || tagName == "style" {
					endTag := findRawEndTag(text, i, tagName)
					if endTag < 0 {
						break
					}
					i = endTag
				}
				continue
			}
			i++
			continue
		}
		// Text chunk up to next '<'
		nextLT := strings.IndexByte(text[i:], '<')
		var chunk string
		if nextLT < 0 {
			chunk = text[i:]
			i = n
		} else {
			chunk = text[i : i+nextLT]
			i += nextLT
		}
		for _, m := range entityRefRe.FindAllStringSubmatch(chunk, -1) {
			name := m[1]
			if !isValidHTML5Entity(name) {
				p.invalidEntities[name] = struct{}{}
			}
		}
	}
	return p
}

func isValidHTML5Entity(name string) bool {
	ref := "&" + name + ";"
	unescaped := html.UnescapeString(ref)
	if unescaped == ref {
		return false
	}
	// Go's html.UnescapeString expands legacy semicolon-less prefixes (e.g. &not in &notreal;),
	// leaving the trailing ';' intact. Only &semi; legitimately decodes to a trailing ';'.
	if name != "semi" && strings.HasSuffix(unescaped, ";") {
		return false
	}
	return true
}

type htmlAttr struct {
	name  string
	value string
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isTagNameChar(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9') || b == '-' || b == ':' || b == '_'
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func parseStartTag(text string, start int) (string, []htmlAttr, int) {
	n := len(text)
	i := start + 1
	nameStart := i
	for i < n && isTagNameChar(text[i]) {
		i++
	}
	tagName := strings.ToLower(text[nameStart:i])
	var attrs []htmlAttr
	for i < n {
		for i < n && isSpace(text[i]) {
			i++
		}
		if i >= n {
			break
		}
		if text[i] == '>' {
			i++
			break
		}
		if text[i] == '/' {
			if i+1 < n && text[i+1] == '>' {
				i += 2
				break
			}
			i++
			continue
		}
		attrStart := i
		for i < n && !isSpace(text[i]) && text[i] != '=' && text[i] != '>' && text[i] != '/' {
			i++
		}
		attrName := strings.ToLower(text[attrStart:i])
		for i < n && isSpace(text[i]) {
			i++
		}
		attrVal := ""
		if i < n && text[i] == '=' {
			i++
			for i < n && isSpace(text[i]) {
				i++
			}
			if i < n && (text[i] == '"' || text[i] == '\'') {
				quote := text[i]
				i++
				valStart := i
				for i < n && text[i] != quote {
					i++
				}
				attrVal = text[valStart:i]
				if i < n {
					i++
				}
			} else {
				valStart := i
				for i < n && !isSpace(text[i]) && text[i] != '>' {
					i++
				}
				attrVal = text[valStart:i]
			}
		}
		if attrName != "" {
			attrs = append(attrs, htmlAttr{name: attrName, value: attrVal})
		}
	}
	return tagName, attrs, i
}

func findRawEndTag(text string, from int, tagName string) int {
	lower := strings.ToLower(text[from:])
	needle := "</" + tagName
	searchFrom := 0
	for {
		idx := strings.Index(lower[searchFrom:], needle)
		if idx < 0 {
			return -1
		}
		pos := searchFrom + idx + len(needle)
		if pos < len(lower) && (lower[pos] == '>' || isSpace(lower[pos])) {
			gt := strings.IndexByte(lower[pos:], '>')
			if gt < 0 {
				return -1
			}
			return from + pos + gt + 1
		}
		searchFrom += idx + len(needle)
	}
}

func resolvePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if eval, err := filepath.EvalSymlinks(abs); err == nil {
		return eval
	}
	return abs
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func isRegularFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

func checkPage(root, file string) ([]string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	text := string(raw)
	page := parsePage(text)
	var issues []string

	if privateCopy(text) {
		issues = append(issues, "private, stale or prototype reference")
	}

	if len(page.invalidEntities) > 0 {
		names := make([]string, 0, len(page.invalidEntities))
		for name := range page.invalidEntities {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			issues = append(issues, fmt.Sprintf("unknown HTML entity &%s;", name))
		}
	}

	for _, name := range page.idOrder {
		if page.ids[name] > 1 {
			issues = append(issues, fmt.Sprintf("duplicate id: %s", name))
		}
	}

	for _, m := range svgURLFragRe.FindAllStringSubmatch(text, -1) {
		frag := m[1]
		if _, ok := page.ids[frag]; !ok {
			issues = append(issues, fmt.Sprintf("unknown SVG paint or marker id: %s", frag))
		}
	}

	for _, link := range page.links {
		u, err := url.Parse(link)
		if err != nil {
			issues = append(issues, fmt.Sprintf("unpublished local link: %s", link))
			continue
		}
		if u.Scheme != "" || u.Host != "" || strings.HasPrefix(link, "//") {
			continue
		}
		decodedPath, err := url.PathUnescape(u.Path)
		if err != nil {
			decodedPath = u.Path
		}
		if decodedPath == "" {
			// The overview applications use client-side hash routers.
			if filepath.Base(file) == "engineering.html" && u.Fragment != "" {
				frag, err := url.PathUnescape(u.Fragment)
				if err != nil {
					frag = u.Fragment
				}
				if _, ok := page.ids[frag]; !ok {
					issues = append(issues, fmt.Sprintf("missing target: %s", link))
				}
			}
			continue
		}
		if decodedPath == "/_vercel/insights/script.js" {
			continue // Provided by the host.
		}
		var target string
		if strings.HasPrefix(decodedPath, "/") {
			target = filepath.Join(root, strings.TrimLeft(decodedPath, "/"))
		} else {
			target = filepath.Join(filepath.Dir(file), decodedPath)
		}
		target = resolvePath(target)
		if info, err := os.Stat(target); err == nil && info.IsDir() {
			target = filepath.Join(target, "index.html")
		}
		if !isWithinRoot(root, target) || !isRegularFile(target) {
			issues = append(issues, fmt.Sprintf("unpublished local link: %s", link))
		}
	}
	return issues, nil
}

func checkBanner(file string) ([]string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	text := string(raw)
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var issues []string
	ids := make(map[string]struct{})
	sawRoot := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse SVG %s: %w", file, err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !sawRoot {
			sawRoot = true
			viewBox := ""
			for _, a := range se.Attr {
				if a.Name.Local == "viewBox" && a.Name.Space == "" {
					viewBox = a.Value
				}
			}
			if se.Name.Space != "http://www.w3.org/2000/svg" || se.Name.Local != "svg" || viewBox != "0 0 840 176" {
				issues = append(issues, "expected an 840 × 176 SVG")
			}
		}
		if se.Name.Local == "script" || se.Name.Local == "foreignObject" {
			issues = append(issues, "active SVG content")
		}
		for _, a := range se.Attr {
			if a.Name.Local == "id" && a.Name.Space == "" && a.Value != "" {
				if _, dup := ids[a.Value]; dup {
					issues = append(issues, "duplicate SVG id")
				}
				ids[a.Value] = struct{}{}
			}
			if (a.Name.Space == "" && strings.HasPrefix(a.Name.Local, "on")) ||
				(strings.HasSuffix(a.Name.Local, "href") && !strings.HasPrefix(a.Value, "#")) {
				issues = append(issues, "active or external SVG attribute")
			}
		}
	}
	if !sawRoot {
		issues = append(issues, "expected an 840 × 176 SVG")
	}
	if privateCopy(text) || svgExternalRefRe.MatchString(text) {
		issues = append(issues, "private or external SVG reference")
	}
	return issues, nil
}

func audit(root, repo string) ([]string, error) {
	root = resolvePath(root)
	repo = resolvePath(repo)
	var issues []string

	for _, name := range requiredAssets {
		if !isRegularFile(filepath.Join(root, name)) {
			issues = append(issues, fmt.Sprintf("missing published asset: %s", name))
		}
	}

	var htmlFiles []string
	if info, err := os.Stat(root); err == nil && info.IsDir() {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".html") {
				htmlFiles = append(htmlFiles, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(htmlFiles)
	for _, page := range htmlFiles {
		pageIssues, err := checkPage(root, page)
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(root, page)
		if err != nil {
			rel = page
		}
		rel = filepath.ToSlash(rel)
		for _, issue := range pageIssues {
			issues = append(issues, fmt.Sprintf("%s: %s", rel, issue))
		}
	}

	readmePath := filepath.Join(repo, "README.md")
	readmeRaw, err := os.ReadFile(readmePath)
	if err != nil {
		return nil, err
	}
	readme := string(readmeRaw)
	if privateCopy(readme) {
		issues = append(issues, "README: private, stale or prototype reference")
	}

	for _, mode := range []struct {
		name string
		re   *regexp.Regexp
	}{
		{"light", lightPlateRe},
		{"dark", darkPlateRe},
	} {
		matches := mode.re.FindAllStringSubmatch(readme, -1)
		seen := make(map[string]struct{})
		var paths []string
		for _, m := range matches {
			if _, ok := seen[m[1]]; !ok {
				seen[m[1]] = struct{}{}
				paths = append(paths, m[1])
			}
		}
		sort.Strings(paths)
		if len(paths) == 0 {
			issues = append(issues, fmt.Sprintf("README: missing %s plate", mode.name))
			continue
		}
		for _, name := range paths {
			bannerIssues, err := checkBanner(filepath.Join(repo, filepath.FromSlash(name)))
			if err != nil {
				return nil, err
			}
			for _, issue := range bannerIssues {
				issues = append(issues, fmt.Sprintf("%s: %s", name, issue))
			}
		}
	}

	collectionPath := filepath.Join(repo, "collection.json")
	if isRegularFile(collectionPath) {
		raw, err := os.ReadFile(collectionPath)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Components []json.RawMessage `json:"components"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		count := len(doc.Components)
		filesToCheck := []string{readmePath}
		filesToCheck = append(filesToCheck, htmlFiles...)
		if entries, err := filepath.Glob(filepath.Join(repo, "assets", "*.svg")); err == nil {
			sort.Strings(entries)
			filesToCheck = append(filesToCheck, entries...)
		}
		for _, file := range filesToCheck {
			data, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			for _, m := range catalogCountRe.FindAllStringSubmatch(string(data), -1) {
				n, err := strconv.Atoi(m[1])
				if err == nil && n != count {
					issues = append(issues, fmt.Sprintf("%s: catalog has %d components, not %d", filepath.Base(file), count, n))
				}
			}
		}
	}

	return issues, nil
}

func parseArgs(args []string) (output string, repo string, err error) {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	repo = cwd
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return "", "", fmt.Errorf("usage: check_public_site <output> [--repo <dir>]")
		case arg == "--repo" || arg == "-repo":
			if i+1 >= len(args) {
				return "", "", fmt.Errorf("--repo requires a value")
			}
			i++
			repo = args[i]
		case strings.HasPrefix(arg, "--repo="):
			repo = strings.TrimPrefix(arg, "--repo=")
		case strings.HasPrefix(arg, "-repo="):
			repo = strings.TrimPrefix(arg, "-repo=")
		case strings.HasPrefix(arg, "-"):
			return "", "", fmt.Errorf("unknown flag: %s", arg)
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		return "", "", fmt.Errorf("usage: check_public_site <output> [--repo <dir>]")
	}
	return positional[0], repo, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	output, repo, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	issues, err := audit(output, repo)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if len(issues) > 0 {
		fmt.Fprintln(stderr, strings.Join(issues, "\n"))
		return 1
	}
	fmt.Fprintln(stdout, "Checked public pages, links and README plates.")
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
