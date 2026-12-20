package contract_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/execution"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

type noopChecks struct{}

func (noopChecks) Control(execution.ExecutionGrant, execution.SandboxAttestation, execution.Control) error {
	return nil
}
func (noopChecks) Journal(execution.ExecutionGrant, execution.SandboxAttestation) error { return nil }
func (noopChecks) Result(execution.ExecutionGrant, execution.SandboxAttestation) error  { return nil }

func TestLiveRuntimeAgainstGoldenVectors(t *testing.T) {
	ctx := context.Background()
	root := parse[nex.Public](t, file("root"))
	b := parse[trust.TrustBundle](t, file("bundle"))
	head4 := trust.Head{Sequence: "4", Hash: must(b.Events[3].TryPacketHash())}
	later := parse[trust.TrustBundle](t, file("later"))
	head5 := trust.Head{Sequence: "5", Hash: must(later.Events[4].TryPacketHash())}

	now := time.Date(2026, 12, 20, 12, 8, 0, 0, time.UTC)
	anchor4 := trust.Anchor{Root: root, Domain: "lab.example", Floor: head4, MaxAge: time.Hour}

	store, err := trust.NewFileKeyLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SeedFloor(ctx, anchor4); err != nil {
		t.Fatal(err)
	}
	snap4, err := store.Verify(file("bundle"), anchor4, now)
	if err != nil {
		t.Fatal(err)
	}

	codec := attest.NewCodec()
	repWant := attest.Expect{
		Domain: "lab.example", Principal: "speculum", Role: "reporter", Scope: "repo:demo",
		Audience: "review.example", Kind: "agent-report/v1", Subject: "speculum",
		MaxBytes: 1 << 20, MaxAge: 10 * time.Minute,
	}
	rv, err := codec.Verify(file("report-packet"), bytes.NewReader(file("report")), nil, snap4, repWant, now)
	if err != nil {
		t.Fatal("golden report live verify failed:", err)
	}
	if rv.PacketID != "2f16e38073ab3bc52bcb50fe7099ba617db39547276363bd5211d80d3ee094e9" {
		t.Fatalf("unexpected report packet ID: %s", rv.PacketID)
	}

	// Golden grant passes CheckGrant at height 41 and fails at height 42.
	g := parse[execution.ExecutionGrant](t, file("grant"))
	wantExec := execution.Expected{
		Domain: "lab.example", Scope: "repo:demo", Audience: "review.example", Issuer: "issuer",
		Grant: g, MaxAge: 10 * time.Minute,
	}
	v := execution.NewVerifier()
	grantIn := execution.Input{Packet: file("grant-packet"), Body: file("grant")}
	if _, err := v.CheckGrant(grantIn, snap4, wantExec, now, 41); err != nil {
		t.Fatal("golden grant CheckGrant failed:", err)
	}
	if _, err := v.CheckGrant(grantIn, snap4, wantExec, now, 42); err == nil {
		t.Fatal("accepted grant at LeaseUntilHeight")
	}

	// Golden denied receipt has valid issuer+host signatures, yet ReviewRun MUST reject it.
	deniedIn := execution.Input{Packet: file("denied-packet"), Body: file("denied"), Manifest: file("manifest")}
	_, err = v.ReviewRun(grantIn, deniedIn, snap4, wantExec, ref(file("manifest")), noopChecks{}, now)
	var fail *contract.Failure
	if !errors.As(err, &fail) || fail.Code != contract.CodeIncomplete {
		t.Fatalf("golden denied receipt returned %v, want %s", err, contract.CodeIncomplete)
	}

	// Advance durable floor from head 4 -> head 5 (tombstones old reporter; new reporter stays live).
	snap5, err := store.Verify(file("later"), anchor4, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap5.Head() != head5 {
		t.Fatalf("unexpected head5: %+v", snap5.Head())
	}
	if err := store.Advance(ctx, anchor4, snap5); err != nil {
		t.Fatal(err)
	}
	// New reporter report still verifies at head 5.
	if _, err := codec.Verify(file("report-packet"), bytes.NewReader(file("report")), nil, snap5, repWant, now); err != nil {
		t.Fatal("new reporter failed at head 5:", err)
	}
	// Replaying head 4 bundle against advanced floor is rejected as rollback.
	anchor5, err := store.LoadAnchor("lab.example", root, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(file("bundle"), anchor5, now); !errors.As(err, &fail) || fail.Code != contract.CodeRollback {
		t.Fatalf("rollback check got %v want rollback", err)
	}
}
