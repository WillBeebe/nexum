package pactum

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPactumStdlibOnlyAndZeroNewExternalDeps(t *testing.T) {
	t.Parallel()

	pactumDir, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("filepath.Abs(.): %v", err)
	}
	modRoot := filepath.Dir(pactumDir)

	goModBytes, err := os.ReadFile(filepath.Join(modRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read nexum go.mod: %v", err)
	}
	allowedExternal := map[string]bool{
		"github.com/WillBeebe/mater":  true,
		"github.com/WillBeebe/pgwire": true,
		"golang.org/x/sys":            true,
	}
	inRequireBlock := false
	for rawLine := range strings.SplitSeq(string(goModBytes), "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "replace ") || line == "replace (" {
			t.Fatalf("nexum go.mod must not contain replace directives: %q", rawLine)
		}
		if line == "require (" {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}
		var depSpec string
		if inRequireBlock {
			depSpec = line
		} else if after, ok := strings.CutPrefix(line, "require "); ok {
			depSpec = strings.TrimSpace(after)
		} else {
			continue
		}
		fields := strings.Fields(depSpec)
		if len(fields) < 2 {
			continue
		}
		modPath := fields[0]
		if !allowedExternal[modPath] {
			t.Fatalf("nexum go.mod introduced unexpected external dependency %q", modPath)
		}
	}

	fset := token.NewFileSet()
	checkedFiles := 0
	err = filepath.WalkDir(pactumDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		checkedFiles++
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(strings.ToLower(impPath), "fari") {
				t.Errorf("%s import path %q violates N3 zero-fari import invariant", path, impPath)
			}
			if impPath == "database/sql" || strings.HasPrefix(impPath, "database/sql/") {
				t.Errorf("%s imports forbidden database/sql package %q", path, impPath)
			}
			if impPath == "github.com/WillBeebe/nexum/v3/pactum" ||
				strings.HasPrefix(impPath, "github.com/WillBeebe/nexum/v3/pactum/") {
				continue
			}
			firstSeg, _, _ := strings.Cut(impPath, "/")
			if strings.Contains(firstSeg, ".") {
				t.Errorf("%s imports non-stdlib module %q", path, impPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk nexum/pactum: %v", err)
	}
	if checkedFiles < 12 {
		t.Fatalf("expected >= 12 Go files in nexum/pactum, checked %d", checkedFiles)
	}
}

func TestNoPGWireImportInNexum(t *testing.T) {
	t.Parallel()

	pactumDir, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("filepath.Abs(.): %v", err)
	}
	modRoot := filepath.Dir(pactumDir)
	fset := token.NewFileSet()
	err = filepath.WalkDir(modRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "third_party" || (base == "dist" && filepath.Base(filepath.Dir(path)) == "site") {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if impPath == "github.com/WillBeebe/pgwire" || strings.HasPrefix(impPath, "github.com/WillBeebe/pgwire/") {
				t.Errorf("%s imports forbidden pgwire package %q", path, impPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk nexum: %v", err)
	}
}
