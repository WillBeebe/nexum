package session

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

// TestSessionV2RetirementGuard provides an offline, compiler-verified guard
// proving that nexum/session contains zero retired V2 symbols, routes strictly
// onto native V3 stores and comlink-agreement-v3 envelopes, and logs exact
// per-file and subtree SHA-256 digests into verbose test output.
func TestSessionV2RetirementGuard(t *testing.T) {
	// Compile-time assertions proving Session is wired strictly onto native V3 stores/APIs.
	var zero Session
	var (
		_ *nex.ProtocolV3Store                                                                     = zero.store
		_ *nex.AccordV3Store                                                                       = zero.accords
		_ *adapter.ProtocolAuthority                                                               = zero.auth
		_ *adapter.AccordAuthority                                                                 = zero.accordAuth
		_ func(*Session, string) (nex.ProtocolV3DerivedIndex, bool, error)                         = (*Session).View
		_ func(*Session, string) (nex.ProtocolV3EvidenceBundle, error)                             = (*Session).ExportBundle
		_ func(*Session, nex.PublicAccordV3Spec) (nex.PublicAccordV3Bundle, []byte, error)         = (*Session).OpenAccord
		_ func(*Session, nex.TaskHandoffV3, nex.TaskHandoffV3Pins) (nex.TaskResult, []byte, error) = (*Session).PrepareHandoff
	)

	// Verify sole active envelope prefix and fail-closed rejection of retired v1/v2 prefixes.
	if magicV3 != "comlink-agreement-v3\n" || versionV3 != 3 {
		t.Fatalf("unexpected active envelope header: magicV3=%q versionV3=%d", magicV3, versionV3)
	}
	if !IsEnvelope([]byte("comlink-agreement-v3\n{}")) {
		t.Fatal("IsEnvelope rejected active comlink-agreement-v3 prefix")
	}
	for _, retired := range []string{"comlink-agreement-v1\n{}", "comlink-agreement-v2\n{}"} {
		if IsEnvelope([]byte(retired)) {
			t.Fatalf("IsEnvelope accepted retired prefix %q", retired)
		}
		if _, err := decode([]byte(retired)); !errors.Is(err, adapter.ErrForeign) {
			t.Fatalf("decode(%q) err=%v, want adapter.ErrForeign", retired, err)
		}
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}
	var goFiles []string
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".go") {
			goFiles = append(goFiles, ent.Name())
		}
	}
	slices.Sort(goFiles)
	if len(goFiles) == 0 {
		t.Fatal("no .go files found in nexum/session")
	}

	retiredSymbols := regexp.MustCompile(`\b(ProtocolStore|AccordStore|ApplyV1|TwoPartyV2|ThreePartyV2|AccordBundle|AccordSpec|AccordCommand|ProtocolBundle|OpenAgreementV2|ProtocolVersionV2|EvidenceProtocolBundle|EvidenceTaskHandoff|ProtocolSpec|TaskHandoff)\b`)
	retiredWire := regexp.MustCompile(`comlink-agreement-v[12]`)

	subtree := sha256.New()
	prodMatches := 0
	testMatches := 0
	retiredWireRefs := 0

	for _, name := range goFiles {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		sum := sha256.Sum256(raw)
		hexSum := hex.EncodeToString(sum[:])
		t.Logf("session_file=%s sha256=%s bytes=%d", name, hexSum, len(raw))
		subtree.Write([]byte(name + ":" + hexSum + "\n"))

		if name == "v2_retirement_guard_test.go" {
			continue
		}
		isTest := strings.HasSuffix(name, "_test.go")
		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			if m := retiredSymbols.FindString(line); m != "" {
				if isTest {
					testMatches++
				} else {
					prodMatches++
				}
				t.Errorf("%s:%d contains retired V2 symbol %q: %s", name, idx+1, m, strings.TrimSpace(line))
			}
			if !isTest && retiredWire.MatchString(line) {
				trimmed := strings.TrimSpace(line)
				allowed := name == "envelope.go" &&
					(strings.HasPrefix(trimmed, "retiredMagicV1") ||
						strings.HasPrefix(trimmed, "retiredMagicV2") ||
						strings.HasPrefix(trimmed, "//"))
				if !allowed {
					t.Errorf("%s:%d unexpected retired v1/v2 wire reference: %s", name, idx+1, trimmed)
				}
				if strings.HasPrefix(trimmed, "retiredMagicV") {
					retiredWireRefs++
				}
			}
		}
	}

	if retiredWireRefs != 2 {
		t.Errorf("expected exactly 2 retiredMagicV{1,2} rejection constants in envelope.go, found %d", retiredWireRefs)
	}
	t.Logf("session_subtree_sha256=%s files=%d retired_v2_prod_matches=%d retired_v2_test_matches=%d retired_wire_reject_consts=%d",
		hex.EncodeToString(subtree.Sum(nil)), len(goFiles), prodMatches, testMatches, retiredWireRefs)
}
