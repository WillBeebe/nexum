package histpolicy_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/WillBeebe/nexum/v3/contract/attest"
	p "github.com/WillBeebe/nexum/v3/contract/internal/histpolicy"
)

func TestAll144Rows(t *testing.T) {
	var set struct {
		ABI    string `json:"abi"`
		SHA    string `json:"source_sha256"`
		Tables []struct {
			Name, Result string
			Inputs       []struct {
				Name, Type string
				Values     []string
			}
			Rows []string
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := json.Unmarshal(read("history.table.json"), &set); err != nil {
		t.Fatal(err)
	}
	if set.SHA != attest.PolicySHA256 || set.SHA != fmt.Sprintf("%x", sha256.Sum256(read("history.fari"))) || set.ABI != "fari.table/1" || len(set.Tables) != 2 {
		t.Fatal("table/source drift")
	}
	roles, decisions := set.Tables[0], set.Tables[1]
	if roles.Name != "role_matches" || roles.Result != "Bool" || len(roles.Inputs) != 2 || len(roles.Rows) != 16 || decisions.Name != "history" || decisions.Result != "Finding" || len(decisions.Rows) != 128 || len(decisions.Inputs) != 7 {
		t.Fatal("shape drift")
	}
	if !slices.Equal(roles.Inputs[0].Values, []string{"Report", "Claim", "Grant", "Receipt"}) || !slices.Equal(roles.Inputs[1].Values, []string{"Reporter", "ClaimAuthor", "GrantIssuer", "HostAttester"}) {
		t.Fatal("role order")
	}
	for i, row := range roles.Rows {
		v, err := p.RoleMatches(p.EvidenceKind(i/4+1), p.SignerRole(i%4+1))
		if err != nil || v != (i/4 == i%4) || row != strconv.FormatBool(v) {
			t.Fatal("role row", i)
		}
	}
	if _, err := p.RoleMatches(0, 0); err == nil {
		t.Fatal("zero tags must fail")
	}
	for i, name := range []string{"fresh", "compromised", "quorum", "ordered", "key_window", "evidence_window", "bound"} {
		x := decisions.Inputs[i]
		if x.Name != name || x.Type != "Bool" || !slices.Equal(x.Values, []string{"false", "true"}) {
			t.Fatal("input order", name)
		}
	}
	names := []string{"", "RefreshTrust", "RejectCompromise", "RejectTime", "OutsideWindow", "RejectContext", "HistoricalOnly"}
	for i, row := range decisions.Rows {
		bit := func(j int) bool { return i&(1<<(6-j)) != 0 }
		got, err := p.History(bit(0), bit(1), bit(2), bit(3), bit(4), bit(5), bit(6))
		want := "HistoricalOnly"
		switch {
		case !bit(0):
			want = "RefreshTrust"
		case bit(1):
			want = "RejectCompromise"
		case !bit(2) || !bit(3):
			want = "RejectTime"
		case !bit(4) || !bit(5):
			want = "OutsideWindow"
		case !bit(6):
			want = "RejectContext"
		}
		if err != nil || !got.IsValid() || names[got] != row || row != want {
			t.Fatal("history row", i, got, row, want, err)
		}
	}
}
