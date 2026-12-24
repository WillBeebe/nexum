package execution_test

import (
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/execution"
	"github.com/WillBeebe/nexum/v3/contract/internal/execw5"
)

func TestExecW5MountAndGrantBoundaries(t *testing.T) {
	// ValidateMountPath exact 1024 vs 1025 and 64 segments vs 65 segments.
	p1024 := strings.Repeat("a", 1024)
	if dec, err := execw5.TryValidateMountPath(int64(len(p1024)), p1024); err != nil || !dec.Ok {
		t.Fatalf("1024-byte mount path failed: dec=%+v err=%v", dec, err)
	}
	if dec, err := execw5.TryValidateMountPath(1025, ""); err != nil || dec.Ok || dec.Field != "mount_path" {
		t.Fatalf("1025-byte mount path should fail with mount_path: dec=%+v err=%v", dec, err)
	}
	seg64 := strings.Repeat("a/", 63) + "b"
	if dec, err := execw5.TryValidateMountPath(int64(len(seg64)), seg64); err != nil || !dec.Ok {
		t.Fatalf("64-segment mount path failed: dec=%+v err=%v", dec, err)
	}
	seg65 := strings.Repeat("a/", 64) + "b"
	if dec, err := execw5.TryValidateMountPath(int64(len(seg65)), seg65); err != nil || dec.Ok || dec.Code != contract.CodeLimit {
		t.Fatalf("65-segment mount path got dec=%+v err=%v, want limit", dec, err)
	}

	// Non-adjacent mount overlap: "a", "a-b", "a/c" (because '-'=45 < '/'=47 in ASCII sort!).
	lim := execw5.GrantLimitsSpec{
		PosNumsOk: true, SpendOk: true, Egress: "deny",
		ModelsNonnil: true, MountsNonnil: true, MountsCount: 3,
		Mounts: []execw5.MountItem{
			{Kind: "directory", Access: "read", PathLen: 1, Path: "a"},
			{Kind: "directory", Access: "read", PathLen: 3, Path: "a-b"},
			{Kind: "file", Access: "read", PathLen: 3, Path: "a/c"},
		},
		ToolsNonnil: true, RegionsNonnil: true, EnvNonnil: true,
	}
	if dec, err := execw5.TryValidateLimits(lim); err != nil || dec.Ok || dec.Field != "mount_overlap" {
		t.Fatalf("non-adjacent mount overlap should be caught: dec=%+v err=%v", dec, err)
	}

	// Grant with >128 mounts fails cleanly with CodeLimit ("mounts").
	mounts129 := make([]execution.Mount, 129)
	for i := range mounts129 {
		mounts129[i] = execution.Mount{Kind: "file", Access: "read", Path: "f" + strings.Repeat("x", i+1)}
	}
	err := execution.ValidateGrant(execution.ExecutionGrant{
		Schema:          execution.GrantSchema,
		Attempt:         contract.Attempt{Goal: "g", Protocol: "p", Task: "t", Worker: "w", Request: "r", Generation: "1", LeaseUntilHeight: "10"},
		AgreementDigest: strings.Repeat("a", 64),
		Revision:        "1",
		Reservation:     execution.Reservation{ID: "r1", Fence: "1", Machine: "m1", GrantsSHA256: strings.Repeat("b", 64)},
		ProfileDigest:   strings.Repeat("c", 64),
		Host:            "host1",
		Session:         strings.Repeat("1", 32),
		Observer:        strings.Repeat("d", 64),
		NotBefore:       "2026-12-20T12:00:00Z",
		Expires:         "2026-12-20T13:00:00Z",
		Limits: execution.Limits{
			CPUMilli: "100", MemoryBytes: "100", TimeoutSeconds: "10", MaxOpenFiles: "10", ComputeCredits: "1", SpendUSDMicros: "0",
			Egress: "deny", Models: []execution.Model{}, Mounts: mounts129, Tools: []string{}, Regions: []string{}, EnvAllowlist: []string{},
		},
		Required: []string{"budget"},
	})
	assertCode(t, err, contract.CodeLimit)
}
