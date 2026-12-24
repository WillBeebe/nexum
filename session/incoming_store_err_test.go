package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestFariIncomingOpenApplyStoreErrorPropagation(t *testing.T) {
	t.Parallel()
	a, b := openPair(t)
	id, openEnv := openBoth(t, a, b)
	deliver(t, b, a.self, openEnv)

	reportIn := agreementInput(id, "b-report", "report", "peer")
	reportIn.Summary = "summary"
	applyEnv := mustApply(t, b, reportIn)

	// Corrupt stored protocol spec/transcript in b.agreementsDir so Create still
	// sees the entry (ErrExists) while ExportSignedBytes / strict decode fails.
	corruptProtocolFiles := func(dir string) int {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || strings.HasPrefix(name, ".") || strings.Contains(name, "profile") || strings.Contains(name, "marker") {
				continue
			}
			p := filepath.Join(dir, name)
			raw, rerr := os.ReadFile(p)
			if rerr == nil && len(raw) > 8 {
				raw[len(raw)-1] ^= 0xff
				if werr := os.WriteFile(p, raw, 0600); werr != nil {
					t.Fatal(werr)
				}
				n++
			}
		}
		return n
	}

	// Corrupt inside nested protocol dir if present, else top-level files on both
	// b (for incomingOpen from a) and a (for incomingApply from b).
	corruptStore := func(root string) {
		corrupted := corruptProtocolFiles(root)
		if entries, err := os.ReadDir(root); err == nil {
			for _, ent := range entries {
				if ent.IsDir() && !strings.HasPrefix(ent.Name(), ".") {
					corrupted += corruptProtocolFiles(filepath.Join(root, ent.Name()))
				}
			}
		}
		if corrupted == 0 {
			t.Fatalf("expected protocol store files under %s", root)
		}
	}
	corruptStore(b.agreementsDir)
	corruptStore(a.agreementsDir)

	if _, _, err := b.IncomingWithAck(openEnv, a.self); err == nil || errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("incomingOpen with corrupted store err=%v, want non-ErrForeign store error", err)
	}
	if _, _, err := a.IncomingWithAck(applyEnv, b.self); err == nil || errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("incomingApply with corrupted store err=%v, want non-ErrForeign store error", err)
	}

	// Malformed wire payload still fails closed as ErrForeign without leaking store errors.
	badApply, err := encode(Envelope{
		Kind:        kindApply,
		ProtocolID:  id,
		Sender:      b.self,
		CommandHash: nex.Hash("wrong"),
		Signed:      []byte("not-a-payload"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.IncomingWithAck(badApply, b.self); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("malformed incomingApply err=%v, want ErrForeign", err)
	}
}
