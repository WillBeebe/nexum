package pactum

import (
	"testing"

	"github.com/WillBeebe/nexum/v3/pactum/internal/agreementcore"
	"github.com/WillBeebe/nexum/v3/pactum/internal/jsoncore"
	"github.com/WillBeebe/nexum/v3/pactum/internal/negotiatecore"
	"github.com/WillBeebe/nexum/v3/pactum/internal/policycore"
	"github.com/WillBeebe/nexum/v3/pactum/internal/reportcore"
)

func TestFari5ModulesDirectParity(t *testing.T) {
	ts, err := policycore.TryParseStrictRfc3339Nano("2026-12-14T04:00:00-05:00")
	if err != nil || !ts.Ok || ts.CanonicalUtc != "2026-12-14T09:00:00Z" {
		t.Fatalf("faripolicy RFC3339 offset normalization mismatch: %+v, err=%v", ts, err)
	}
	tsFrac, err := policycore.TryParseStrictRfc3339Nano("2026-12-14T12:00:00.900Z")
	if err != nil || !tsFrac.Ok || tsFrac.CanonicalUtc != "2026-12-14T12:00:00.9Z" {
		t.Fatalf("faripolicy sub-second normalization mismatch: %+v, err=%v", tsFrac, err)
	}

	jRes, err := jsoncore.TryValidateStrictSchemaJson(`{"budget":{"max_cents":10,"max_cents":20}}`, "policy", false)
	if err != nil || jRes.Ok {
		t.Fatalf("farijson must reject duplicate keys: %+v, err=%v", jRes, err)
	}

	if ok, err := negotiatecore.TryNegotiateSampleOk("zulu-requester", "alpha-executor"); err != nil || !ok {
		t.Fatalf("farinegotiate commutative sample failed: ok=%v err=%v", ok, err)
	}
	if ok, err := negotiatecore.TrySubsecSpanConflictRejected(); err != nil || !ok {
		t.Fatalf("farinegotiate sub-second span check failed: ok=%v err=%v", ok, err)
	}

	if ok, err := agreementcore.TryChainLinkGapRejected("sha256:2222222222222222222222222222222222222222222222222222222222222222"); err != nil || !ok {
		t.Fatalf("fariagreement chain gap check failed: ok=%v err=%v", ok, err)
	}
	if ok, err := agreementcore.TryDuplicateApprovalRejected(); err != nil || !ok {
		t.Fatalf("fariagreement duplicate approval check failed: ok=%v err=%v", ok, err)
	}

	if ok, err := reportcore.TryDemoReportOkCheck(true); err != nil || !ok {
		t.Fatalf("farireport ok check failed: ok=%v err=%v", ok, err)
	}
}
