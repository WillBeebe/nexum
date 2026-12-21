package release

import (
	"os"
	"testing"
)

func TestPolicyFariSourceSHA256MatchesFile(t *testing.T) {
	raw, err := os.ReadFile("policy.fari")
	if err != nil {
		t.Fatalf("read policy.fari: %v", err)
	}
	want := SHA256Bytes(raw)
	got := CompareBinaryVerdictResult{}.SourceSHA256()
	if got != want {
		t.Fatalf("policy_fari_gen.go SourceSHA256()=%s does not match policy.fari SHA256=%s; recompile with faric go -package release -o policy_fari_gen.go policy.fari", got, want)
	}
}

func TestCompareBinaryVerdictPolicy(t *testing.T) {
	// Reproduced
	in := DefaultCompareBinaryVerdictInput()
	in.PairOk = true
	in.ExitCode = 0
	in.ReportStatus = "ok"
	in.ResultStatus = "ok"
	in.ResultVerdict = "reproduced"
	in.ArtifactDigestMatch = true
	in.HashesEqual = true
	in.SizesEqual = true
	in.ByteEqual = true
	in.HasFirstDiffOffset = false
	res, err := CompareBinaryVerdict(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ruling != "grant" || res.Status != "ok" || res.Verdict != "reproduced" {
		t.Fatalf("unexpected reproduced ruling: %+v", res)
	}

	// Signed mismatch
	in = DefaultCompareBinaryVerdictInput()
	in.PairOk = true
	in.ExitCode = 2
	in.ReportStatus = "attention"
	in.ResultStatus = "attention"
	in.ResultVerdict = "signed_mismatch"
	in.ArtifactDigestMatch = false
	in.HashesEqual = false
	in.SizesEqual = true
	in.ByteEqual = false
	in.HasFirstDiffOffset = true
	in.SignedMismatchValid = true
	res, err = CompareBinaryVerdict(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ruling != "escalate" || res.Status != "attention" || res.Verdict != "signed_mismatch" {
		t.Fatalf("unexpected mismatch ruling: %+v", res)
	}

	// Unverifiable fallback (e.g. exit code mismatch)
	in.ExitCode = 0
	res, err = CompareBinaryVerdict(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ruling != "deny" || res.Status != "error" || res.Verdict != "unverifiable" {
		t.Fatalf("unexpected unverifiable ruling: %+v", res)
	}
}

func TestAggregateBuildsVerdictPolicy(t *testing.T) {
	cases := []struct {
		name                            string
		okN, missN, misN, unvN          uint64
		wantStatus, wantVerdict, wantRC string
	}{
		{"all_ok", 3, 0, 0, 0, "ok", "reproduced", "0"},
		{"missing_wins", 1, 1, 1, 0, "error", "missing", "3"},
		{"unverifiable_over_mismatch", 1, 0, 1, 1, "error", "unverifiable", "1"},
		{"mismatch_only", 2, 0, 1, 0, "attention", "signed_mismatch", "2"},
		{"incomplete_counts", 2, 0, 0, 0, "error", "unverifiable", "1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := DefaultAggregateBuildsVerdictInput()
			in.TotalCount = 3
			in.ReproducedCount = tc.okN
			in.MissingCount = tc.missN
			in.MismatchCount = tc.misN
			in.UnverifiableCount = tc.unvN
			res, err := AggregateBuildsVerdict(in)
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != tc.wantStatus || res.Verdict != tc.wantVerdict || res.ExitCode != tc.wantRC {
				t.Fatalf("got (%s,%s,%s), want (%s,%s,%s)", res.Status, res.Verdict, res.ExitCode, tc.wantStatus, tc.wantVerdict, tc.wantRC)
			}
		})
	}
}

func TestClaimPolicies(t *testing.T) {
	// Envelope
	env := DefaultCheckReportEnvelopeInput()
	env.Schema = ReportSchema
	env.Project = "nexum"
	env.ExpectedProject = "nexum"
	env.Status = "ok"
	env.HasSummary = true
	env.HasResultObject = true
	if res, err := CheckReportEnvelope(env); err != nil || res.Ruling != "grant" {
		t.Fatalf("expected grant, got %+v err=%v", res, err)
	}
	env.Status = "attention"
	if res, err := CheckReportEnvelope(env); err != nil || res.Ruling != "deny" || res.Value != "status_not_ok" {
		t.Fatalf("expected deny status_not_ok, got %+v err=%v", res, err)
	}

	// Source report
	src := DefaultCheckSourceReportInput()
	src.Project = "comlink"
	src.SourceRevMatch = true
	src.NexumRevMatch = true
	src.VetOk = true
	src.TestOk = true
	src.TestedPackages = 2
	src.RaceEnabled = true
	src.TestDigestValid = true
	src.AdapterOk = true
	src.AdapterTests = 3
	if res, err := CheckSourceReport(src); err != nil || res.Ruling != "grant" {
		t.Fatalf("expected grant, got %+v err=%v", res, err)
	}
	src.AdapterTests = 0
	if res, err := CheckSourceReport(src); err != nil || res.Ruling != "deny" || res.Value != "no_adapter_tests" {
		t.Fatalf("expected deny no_adapter_tests, got %+v err=%v", res, err)
	}

	// Fabrica report
	fab := DefaultCheckFabricaReportInput()
	fab.HasMetrics = true
	fab.OvercommitDetected = false
	fab.Granted = 4
	fab.EventsProcessed = 4
	if res, err := CheckFabricaReport(fab); err != nil || res.Ruling != "grant" {
		t.Fatalf("expected grant, got %+v err=%v", res, err)
	}
	fab.Granted = 3
	if res, err := CheckFabricaReport(fab); err != nil || res.Ruling != "deny" {
		t.Fatalf("expected deny, got %+v err=%v", res, err)
	}

	// Speculum binary claim
	sp := DefaultCheckSpeculumBinaryClaimInput()
	sp.TopReproduced = true
	sp.HasBuild = true
	sp.SourceRevMatch = true
	sp.NexumRevMatch = true
	sp.Verdict = "reproduced"
	sp.FilesCompared = true
	sp.DistinctSigners = true
	sp.DigestsConsistent = true
	if res, err := CheckSpeculumBinaryClaim(sp); err != nil || res.Ruling != "grant" {
		t.Fatalf("expected grant, got %+v err=%v", res, err)
	}
	sp.DigestsConsistent = false
	if res, err := CheckSpeculumBinaryClaim(sp); err != nil || res.Ruling != "deny" {
		t.Fatalf("expected deny, got %+v err=%v", res, err)
	}

	// Invalidation probe
	pr := DefaultCheckInvalidationProbeInput()
	pr.PrevRevision = 1
	pr.NewRevision = 2
	pr.DigestChanged = true
	pr.SourceStale = false
	pr.TotalClaims = 9
	pr.StaleCount = 5
	pr.AffectedExactMatch = true
	pr.UnaffectedExactMatch = true
	pr.ConclusionLast = true
	pr.ConclusionStale = true
	pr.ConclusionExpired = false
	pr.OriginalPreserved = true
	if res, err := CheckInvalidationProbe(pr); err != nil || res.Ruling != "grant" {
		t.Fatalf("expected grant, got %+v err=%v", res, err)
	}
	pr.ConclusionLast = false
	if res, err := CheckInvalidationProbe(pr); err != nil || res.Ruling != "deny" || res.Value != "queue_order_mismatch" {
		t.Fatalf("expected deny queue_order_mismatch, got %+v err=%v", res, err)
	}
}
