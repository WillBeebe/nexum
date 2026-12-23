package nexpolicy_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	p "github.com/WillBeebe/nexum/v3/nex/internal/nexpolicy"
)

func TestNexPolicyTruthTables(t *testing.T) {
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
	if err := json.Unmarshal(read("policy.table.json"), &set); err != nil {
		t.Fatal(err)
	}
	if set.SHA != p.SourceSHA256 || set.SHA != fmt.Sprintf("%x", sha256.Sum256(read("policy.fari"))) || set.ABI != "fari.table/1" {
		t.Fatal("table/source drift")
	}
	if len(set.Tables) != 10 {
		t.Fatalf("expected 10 decision tables, got %d", len(set.Tables))
	}

	// Exhaustive verification of v3_privacy_allowed (5 rows)
	for i, row := range set.Tables[0].Rows {
		got, err := p.V3PrivacyAllowed(p.BallotPrivacyV3(i + 1))
		want := (i + 1) <= 3
		if err != nil || fmt.Sprintf("%t", got) != row || got != want {
			t.Fatalf("v3_privacy_allowed row %d: got=%v err=%v row=%s", i, got, err, row)
		}
	}
	if _, err := p.V3PrivacyAllowed(0); err == nil {
		t.Fatal("zero tag must fail")
	}

	// Exhaustive verification of veto_allowed_for_privacy (5x4 = 20 rows)
	for i, row := range set.Tables[1].Rows {
		priv := p.BallotPrivacyV3(i/4 + 1)
		veto := p.VetoModeV3(i%4 + 1)
		got, err := p.VetoAllowedForPrivacy(priv, veto)
		want := (priv == p.BallotPrivacyV3Public && veto != p.VetoModeV3OtherVeto) ||
			((priv == p.BallotPrivacyV3TwoPhaseSealed || priv == p.BallotPrivacyV3ThresholdPaillier) && veto == p.VetoModeV3Disabled)
		if err != nil || fmt.Sprintf("%t", got) != row || got != want {
			t.Fatalf("veto_allowed_for_privacy row %d: got=%v err=%v row=%s", i, got, err, row)
		}
	}

	// Exhaustive verification of valid_terminal_outcome (4x9 = 36 rows)
	for i, row := range set.Tables[6].Rows {
		out := p.TaskOutcomeV3(i/9 + 1)
		work := p.WorkOutcomeV3(i%9 + 1)
		got, err := p.ValidTerminalOutcome(out, work)
		want := (out == p.TaskOutcomeV3Accepted && work == p.WorkOutcomeV3Completed) ||
			((out == p.TaskOutcomeV3Rejected || out == p.TaskOutcomeV3Incomplete) && work != p.WorkOutcomeV3OtherWorkOutcome)
		if err != nil || fmt.Sprintf("%t", got) != row || got != want {
			t.Fatalf("valid_terminal_outcome row %d: got=%v err=%v row=%s", i, got, err, row)
		}
	}

	// Exhaustive verification of appeal_ballot_choice_valid (4x4 = 16 rows)
	for i, row := range set.Tables[8].Rows {
		opt := p.AppealVerdictOption(i/4 + 1)
		pos := p.BallotPositionV3(i%4 + 1)
		got, err := p.AppealBallotChoiceValid(opt, pos)
		want := (opt != p.AppealVerdictOptionOtherAppealOption && pos == p.BallotPositionV3BallotApprove) ||
			(opt == p.AppealVerdictOptionAppealUphold && pos == p.BallotPositionV3BallotAbstain)
		if err != nil || fmt.Sprintf("%t", got) != row || got != want {
			t.Fatalf("appeal_ballot_choice_valid row %d: got=%v err=%v row=%s", i, got, err, row)
		}
	}

	// Exhaustive verification of quorum_early_outcome (2^8 = 256 rows)
	statusNames := []string{"", "QuorumPending", "QuorumAccepted", "QuorumRejected"}
	for i, row := range set.Tables[9].Rows {
		bit := func(j int) bool { return i&(1<<(7-j)) != 0 }
		got, err := p.QuorumEarlyOutcome(bit(0), bit(1), bit(2), bit(3), bit(4), bit(5), bit(6), bit(7))
		if err != nil || !got.IsValid() || statusNames[got] != row {
			t.Fatalf("quorum_early_outcome row %d: got=%v err=%v row=%s", i, got, err, row)
		}
	}
}
