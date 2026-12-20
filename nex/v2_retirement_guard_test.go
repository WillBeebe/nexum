package nex

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNexumV2RetirementGuard proves across the entire nexum module that:
//  1. Retired V2 source files (including protocol_v2.go) do not exist on disk.
//  2. Zero retired V2 symbols remain declared or referenced in any Go AST
//     across every package in the nexum module (production and tests).
//  3. Zero RETIRE-IN-T2 migration markers remain anywhere in nexum.
//  4. Retired comlink-agreement-v1/v2 prefixes appear in production code ONLY
//     as explicit fail-closed rejection constants in session/envelope.go.
//  5. Internal HE package boundary holds (only nex and internal/he import it).
//  6. Native V3 wire/enum/accord validators fail closed on retired V2 inputs.
func TestNexumV2RetirementGuard(t *testing.T) {
	moduleRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve nexum module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(moduleRoot, "go.mod")); err != nil {
		t.Fatalf("expected nexum/go.mod at %s: %v", moduleRoot, err)
	}

	// 1. Deleted V2 files must remain absent.
	retiredFiles := []string{
		"nex/protocol_v2.go",
		"nex/protocol.go",
		"nex/protocol_store.go",
		"nex/accord_store.go",
		"nex/accord_replay.go",
		"nex/accord_export.go",
		"nex/handoff.go",
		"nex/handoff_v2.go",
	}
	for _, rel := range retiredFiles {
		p := filepath.Join(moduleRoot, rel)
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("retired V2 file still exists: %s (stat err=%v)", rel, err)
		}
	}

	// 2. Exact retired V2 symbol names forbidden anywhere in nexum Go ASTs.
	retiredIdents := map[string]bool{
		"ProtocolStore":                true,
		"OpenProtocolStore":            true,
		"OpenProtocolStoreWithBackend": true,
		"ProtocolSpec":                 true,
		"ProtocolCommand":              true,
		"ProtocolBundle":               true,
		"ProtocolView":                 true,
		"ProtocolVersionV1":            true,
		"ProtocolVersionV2":            true,
		"AccordStore":                  true,
		"OpenAccordStore":              true,
		"OpenAccordStoreWithBackend":   true,
		"AccordSpec":                   true,
		"AccordCommand":                true,
		"AccordBundle":                 true,
		"AccordView":                   true,
		"VerifyAccordBundle":           true,
		"ExportAccordBundle":           true,
		"TaskHandoff":                  true,
		"VerifyTaskHandoff":            true,
		"BuildTaskHandoff":             true,
		"EvidenceTaskHandoff":          true,
		"EvidenceProtocolBundle":       true,
		"VerifyProtocolBundle":         true,
		"BindingProtocolSpec":          true,
		"ApplyV1":                      true,
		"TwoPartyV2":                   true,
		"ThreePartyV2":                 true,
		"OpenAgreementV2":              true,
		"BallotPrivacySealed":          true,
	}

	requiredV3Decls := map[string]bool{
		"ProtocolV3Store":                false,
		"OpenProtocolV3Store":            false,
		"AccordV3Store":                  false,
		"OpenAccordV3Store":              false,
		"ProtocolSpecV3":                 false,
		"PublicAccordV3":                 false,
		"TwoPhaseSealedAccord":           false,
		"TaskHandoffV3":                  false,
		"VerifyTaskHandoffV3":            false,
		"VerifyProtocolV3EvidenceBundle": false,
		"VerifyV3AccordBundle":           false,
		"V3AccordExportBundle":           false,
	}

	const internalHEImport = "github.com/WillBeebe/nexum/v3/internal/he"

	fset := token.NewFileSet()
	filesScanned := 0
	dirsSeen := make(map[string]bool)
	retiredMatches := 0
	retireMarkers := 0
	retiredWireRejectConsts := 0
	heBoundaryViolations := 0

	err = filepath.WalkDir(moduleRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(moduleRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		dirsSeen[filepath.ToSlash(filepath.Dir(rel))] = true
		filesScanned++

		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		isGuardFile := relSlash == "nex/v2_retirement_guard_test.go" || relSlash == "session/v2_retirement_guard_test.go"
		isTestFile := strings.HasSuffix(d.Name(), "_test.go")

		if !isGuardFile && strings.Contains(string(raw), "RETIRE-IN-T2") {
			retireMarkers++
			t.Errorf("%s still contains RETIRE-IN-T2 marker", relSlash)
		}

		// Parse AST with comments so imports, identifiers, declarations, and string literals are checked accurately.
		f, err := parser.ParseFile(fset, path, raw, parser.ParseComments)
		if err != nil {
			t.Errorf("parse %s: %v", relSlash, err)
			return nil
		}

		// Verify internal/he import boundary (only nex and internal/* may import internal/he).
		pkgDir := filepath.ToSlash(filepath.Dir(rel))
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if impPath == internalHEImport && pkgDir != "nex" && pkgDir != "internal/he" && !strings.HasPrefix(pkgDir, "internal/") {
				heBoundaryViolations++
				t.Errorf("%s illegally imports %s outside nex/internal/*", relSlash, internalHEImport)
			}
		}

		// Track required V3 top-level declarations in package nex.
		if pkgDir == "nex" && !isTestFile {
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil {
						if _, tracked := requiredV3Decls[d.Name.Name]; tracked {
							requiredV3Decls[d.Name.Name] = true
						}
					}
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						if ts, ok := spec.(*ast.TypeSpec); ok {
							if _, tracked := requiredV3Decls[ts.Name.Name]; tracked {
								requiredV3Decls[ts.Name.Name] = true
							}
						}
					}
				}
			}
		}

		if isGuardFile {
			return nil
		}

		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.Ident:
				if retiredIdents[node.Name] {
					// internal/nexum.OpenAgreementV2 is the low-level Room agreement constructor
					// (unrelated to the retired session.OpenAgreementV2 protocol wrapper).
					if node.Name == "OpenAgreementV2" && pkgDir == "internal/nexum" {
						return true
					}
					retiredMatches++
					pos := fset.Position(node.Pos())
					t.Errorf("%s:%d references retired V2 symbol %q", relSlash, pos.Line, node.Name)
				}
			case *ast.BasicLit:
				if !isTestFile && node.Kind == token.STRING {
					val := node.Value
					if strings.Contains(val, "comlink-agreement-v1") || strings.Contains(val, "comlink-agreement-v2") {
						if relSlash == "session/envelope.go" {
							retiredWireRejectConsts++
						} else {
							retiredMatches++
							pos := fset.Position(node.Pos())
							t.Errorf("%s:%d contains retired wire literal %s", relSlash, pos.Line, val)
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", moduleRoot, err)
	}

	if filesScanned < 40 {
		t.Fatalf("unexpectedly small module scan: files=%d dirs=%d", filesScanned, len(dirsSeen))
	}
	if retiredWireRejectConsts != 2 {
		t.Errorf("expected exactly 2 retired wire reject constants in session/envelope.go, found %d", retiredWireRejectConsts)
	}
	for name, found := range requiredV3Decls {
		if !found {
			t.Errorf("required native V3 declaration missing from package nex: %s", name)
		}
	}

	// 3. Runtime fail-closed verification on retired V2 wire generation, privacy, evidence, and binding values.
	if err := ValidateWireHeaderV3(2, WireSchemaV3, WireKindProtocolSpecV3, WireKindProtocolSpecV3); err == nil {
		t.Fatal("ValidateWireHeaderV3 accepted retired wire_generation=2")
	}
	if validateEvidenceSlotV3Only(EvidenceSlot{ID: "e1", Kind: EvidenceKind("task_handoff")}, map[string]bool{}) == nil {
		t.Fatal("validateEvidenceSlotV3Only accepted retired task_handoff evidence kind")
	}
	if validateEvidenceSlotV3Only(EvidenceSlot{ID: "e2", Kind: EvidenceKind("protocol_bundle")}, map[string]bool{}) == nil {
		t.Fatal("validateEvidenceSlotV3Only accepted retired protocol_bundle evidence kind")
	}
	if validateAccordOptionV3Only(AccordOption{ID: "o1", Title: "V2", Binding: OptionBinding{Kind: BindingKind("protocol_spec")}}, map[string]EvidenceSlot{}, map[string]uint64{}, map[string]uint64{}) == nil {
		t.Fatal("validateAccordOptionV3Only accepted retired protocol_spec binding kind")
	}

	t.Logf("nexum_v2_retirement_guard: packages=%d files=%d retired_v2_ast_matches=%d retire_markers=%d retired_wire_reject_consts=%d he_boundary_violations=%d",
		len(dirsSeen), filesScanned, retiredMatches, retireMarkers, retiredWireRejectConsts, heBoundaryViolations)
}
