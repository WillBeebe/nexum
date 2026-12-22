package session

import (
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

func TestN3SessionRejectsMalformedOutcomeBeforeSigning(t *testing.T) {
	t.Parallel()

	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity: %v", err)
	}
	sess, err := Open(filepath.Join(t.TempDir(), "profile"), id, "n3-interop")
	if err != nil {
		t.Fatalf("session.Open: %v", err)
	}

	if _, env, send, err := sess.Apply(ApplyInput{
		ProtocolID:  nex.Hash("sess-n3-proto"),
		Request:     "req-bad-work-outcome",
		Action:      "report",
		Stage:       "work",
		Digest:      nex.Hash("rep-1"),
		Summary:     "malformed work outcome",
		WorkOutcome: nex.WorkOutcome("completed,park:true,summary:"),
	}); err == nil || len(env) != 0 || send {
		t.Fatalf("session.Apply(report malformed WorkOutcome) unexpectedly passed (env=%d, send=%v, err=%v)", len(env), send, err)
	}

	if _, env, send, err := sess.Apply(ApplyInput{
		ProtocolID:  nex.Hash("sess-n3-proto"),
		Request:     "req-bad-task-outcome",
		Action:      "finalize",
		Outcome:     nex.TaskOutcome("accepted,park:true"),
		WorkOutcome: nex.WorkCompleted,
	}); err == nil || len(env) != 0 || send {
		t.Fatalf("session.Apply(finalize malformed Outcome) unexpectedly passed (env=%d, send=%v, err=%v)", len(env), send, err)
	}
}
