package he

import (
	"crypto/sha256"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type mockCustomProvider struct {
	caps     Capabilities
	base     Provider
	genCalls atomic.Int32
}

func (m *mockCustomProvider) Capabilities() Capabilities {
	return m.caps.Clone()
}

func (m *mockCustomProvider) GeneratePaillier(bits int) (*Paillier, error) {
	m.genCalls.Add(1)
	p, err := m.base.GeneratePaillier(bits)
	if err != nil {
		return nil, err
	}
	p.providerIdentity = m.caps.Identity
	return p, nil
}

func (m *mockCustomProvider) RestorePaillierPrivate(state PrivateState) (*Paillier, error) {
	if state.Provider.IsZero() || !state.Provider.Equal(m.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return restorePrivateWithProvider(state, m.caps.Identity, refSecretScratch)
}

func (m *mockCustomProvider) Encrypt(pub *Paillier, msg *big.Int) ([]byte, error) {
	return m.base.Encrypt(pub, msg)
}

func (m *mockCustomProvider) EncryptWithR(pub *Paillier, msg, r *big.Int) ([]byte, error) {
	return m.base.EncryptWithR(pub, msg, r)
}

func (m *mockCustomProvider) MulUnits(pub *Paillier, r1, r2 *big.Int) (*big.Int, error) {
	return m.base.MulUnits(pub, r1, r2)
}

func (m *mockCustomProvider) ProveBit(pub *Paillier, ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	return m.base.ProveBit(pub, ct, r, bit, domain)
}

func (m *mockCustomProvider) EncryptAndProveBallot(pub *Paillier, req BallotEncryptRequest) (*BallotEncryptResult, error) {
	return m.base.EncryptAndProveBallot(pub, req)
}

func (m *mockCustomProvider) Decrypt(priv *Paillier, ct []byte) (*big.Int, error) {
	if priv == nil || !priv.ProviderIdentity().Equal(m.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return priv.decryptWithScratch(ct, refSecretScratch)
}

func (m *mockCustomProvider) DecryptAndProve(priv *Paillier, ct []byte) (*big.Int, []byte, error) {
	if priv == nil || !priv.ProviderIdentity().Equal(m.caps.Identity) {
		return nil, nil, ErrProviderMismatch
	}
	return priv.decryptAndProveWithScratch(ct, refSecretScratch)
}

func (m *mockCustomProvider) ProveEqual(priv *Paillier, ct []byte, msg, r *big.Int) ([]byte, error) {
	if priv == nil || !priv.ProviderIdentity().Equal(m.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return priv.proveEqualWithScratch(ct, msg, r, refSecretScratch)
}

func (m *mockCustomProvider) GenerateThresholdKey(params ThresholdParams) (*ThresholdPublicKey, []*ThresholdKeyShare, error) {
	m.genCalls.Add(1)
	pk, shares, err := m.base.GenerateThresholdKey(params)
	if err != nil {
		return nil, nil, err
	}
	for _, sh := range shares {
		sh.providerIdentity = m.caps.Identity
	}
	return pk, shares, nil
}

func (m *mockCustomProvider) RestoreThresholdKeyShare(pk *ThresholdPublicKey, index int, shareBytes []byte, id ProviderIdentity) (*ThresholdKeyShare, error) {
	if id.IsZero() || !id.Equal(m.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return restoreThresholdKeyShareWithProvider(pk, index, shareBytes, m.caps.Identity, refSecretScratch)
}

func (m *mockCustomProvider) VerifyKeyShare(pk *ThresholdPublicKey, share *ThresholdKeyShare) error {
	if share != nil && !share.ProviderIdentity().IsZero() && !share.ProviderIdentity().Equal(m.caps.Identity) {
		return ErrProviderMismatch
	}
	return VerifyKeyShare(pk, share)
}

func (m *mockCustomProvider) PartialDecryptBatch(share *ThresholdKeyShare, reqs []ThresholdPartialRequest) ([]*ThresholdPartialShare, error) {
	if share == nil {
		return nil, ErrThresholdKeyShare
	}
	if !share.ProviderIdentity().Equal(m.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return share.partialDecryptBatchWithScratch(reqs, refSecretScratch)
}

func (m *mockCustomProvider) WipeScalar(x *big.Int) {
	m.base.WipeScalar(x)
}

func validReviewedCapabilities(id ProviderIdentity) Capabilities {
	sum := sha256.Sum256([]byte(id.ID + "@" + id.Revision))
	shaHex := strings.ToLower(strings.TrimSpace(bytesToHex(sum[:])))
	maxOpBits := RequiredMaxOperandBits(MaxPaillierBits, MaxThresholdParties, OpAllSecret)
	return Capabilities{
		Identity:            id,
		SupportedOps:        OpAllSecret,
		MinModulusBits:      MinPaillierBits,
		MaxModulusBits:      MaxPaillierBits,
		MaxThresholdParties: MaxThresholdParties,
		MaxOperandBits:      maxOpBits,
		Review: &ReviewAttestation{
			Identity:            id,
			ArtifactSHA256:      shaHex,
			Reviewer:            "external-crypto-audit-team",
			ReviewedAt:          "2026-12-19T00:00:00Z",
			ReportRef:           "audit/2026/paillier-ct-v1",
			CoveredOps:          OpAllSecret,
			MinModulusBits:      MinPaillierBits,
			MaxModulusBits:      MaxPaillierBits,
			MaxThresholdParties: MaxThresholdParties,
			MaxOperandBits:      maxOpBits,
			Platforms: []PlatformTarget{
				CurrentPlatformTarget(),
				{GOOS: "darwin", GOARCH: "arm64"},
			},
		},
	}
}

func bytesToHex(b []byte) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[2*i] = hexDigits[v>>4]
		out[2*i+1] = hexDigits[v&0x0f]
	}
	return string(out)
}

func TestProviderRegistryImmutabilityAndReviewGate(t *testing.T) {
	ref := ReferenceProvider()
	if ref == nil {
		t.Fatal("ReferenceProvider returned nil")
	}
	caps := ref.Capabilities()
	if caps.Identity.ID != ProviderIDReferenceMathBig || caps.Identity.Profile != ProfileReferenceUnreviewed {
		t.Fatalf("unexpected reference identity: %+v", caps.Identity)
	}
	if caps.SupportedOps != OpAllSecret || caps.MinModulusBits != 3072 || caps.MaxModulusBits != 8192 || caps.MaxThresholdParties != 64 {
		t.Fatalf("unexpected reference capabilities: %+v", caps)
	}
	if caps.MaxOperandBits < 2*8192+factorialBig(64).BitLen()+384 {
		t.Fatalf("reference MaxOperandBits too small: %d", caps.MaxOperandBits)
	}
	if caps.Review != nil {
		t.Fatal("reference provider must not claim ReviewAttestation")
	}

	gotRef, err := LookupProvider(ProviderIDReferenceMathBig)
	if err != nil || gotRef.Capabilities().Identity != caps.Identity {
		t.Fatalf("LookupProvider(reference): got (%v, %v)", gotRef, err)
	}
	if _, err := LookupProvider(""); !errors.Is(err, ErrProviderNotRegistered) {
		t.Fatalf("LookupProvider empty: got %v, want ErrProviderNotRegistered", err)
	}
	if _, err := LookupProvider("nexum/he/missing"); !errors.Is(err, ErrProviderNotRegistered) {
		t.Fatalf("LookupProvider missing: got %v, want ErrProviderNotRegistered", err)
	}
	if err := RegisterProvider(nil); !errors.Is(err, ErrProviderNotRegistered) {
		t.Fatalf("RegisterProvider(nil): got %v, want ErrProviderNotRegistered", err)
	}
	if err := RegisterProvider(ref); !errors.Is(err, ErrProviderAlreadyRegistered) {
		t.Fatalf("re-register reference: got %v, want ErrProviderAlreadyRegistered", err)
	}
	badIDProv := &mockCustomProvider{
		caps: Capabilities{Identity: ProviderIdentity{ID: "", Revision: "r1", Profile: ProfileReferenceUnreviewed}},
		base: ref,
	}
	if err := RegisterProvider(badIDProv); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("RegisterProvider empty ID: got %v, want ErrProviderMismatch", err)
	}

	// Register a hardened provider and verify immutability of stored capabilities/review.
	hardID := ProviderIdentity{ID: "nexum/he/test-hardened-imm", Revision: "rev-1", Profile: ProfileHardenedCTReviewed}
	hardCaps := validReviewedCapabilities(hardID)
	mutableMock := &mockCustomProvider{caps: hardCaps, base: ref}
	if err := RegisterProvider(mutableMock); err != nil {
		t.Fatalf("RegisterProvider hardened: %v", err)
	}
	if err := RegisterProvider(mutableMock); !errors.Is(err, ErrProviderAlreadyRegistered) {
		t.Fatalf("duplicate RegisterProvider: got %v, want ErrProviderAlreadyRegistered", err)
	}

	// Mutate caller's original review struct and returned Capabilities copy; registry must remain untouched.
	hardCaps.Review.Reviewer = "tampered-reviewer"
	hardCaps.Review.Platforms[0].GOOS = "tampered-os"
	regProv, err := LookupProvider(hardID.ID)
	if err != nil {
		t.Fatalf("LookupProvider(%s): %v", hardID.ID, err)
	}
	snap1 := regProv.Capabilities()
	snap1.Review.Reviewer = "mutated-copy"
	snap1.Review.Platforms[0].GOARCH = "mutated-arch"
	snap2 := regProv.Capabilities()
	if snap2.Review.Reviewer != "external-crypto-audit-team" {
		t.Fatalf("Capabilities mutated through caller copy: %q", snap2.Review.Reviewer)
	}
	if snap2.Review.Platforms[0] != CurrentPlatformTarget() {
		t.Fatalf("Platforms slice mutated through caller copy: %+v", snap2.Review.Platforms)
	}

	// Enforce=false allows ReferenceProvider for isolated tests; Enforce=true fails closed when ops != 0.
	if err := CheckEnforcementReady(ref, ReadinessRequest{
		RequiredOps: OpAllSecret,
		ModulusBits: 3072,
		Threshold:   2,
		Total:       3,
		Enforce:     false,
	}); err != nil {
		t.Fatalf("CheckEnforcementReady(ref, enforce=false) failed: %v", err)
	}
	if err := CheckEnforcementReady(ref, ReadinessRequest{
		RequiredOps: 0,
		Enforce:     true,
	}); err != nil {
		t.Fatalf("CheckEnforcementReady(ref, ops=0, enforce=true) failed: %v", err)
	}
	if err := CheckEnforcementReady(ref, ReadinessRequest{
		RequiredOps: OpPaillierKeyGen,
		ModulusBits: 3072,
		Enforce:     true,
	}); !errors.Is(err, ErrProviderNotReviewed) {
		t.Fatalf("CheckEnforcementReady(ref, enforce=true): got %v, want ErrProviderNotReviewed", err)
	}
	if err := CheckEnforcementReady(nil, ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true}); !errors.Is(err, ErrProviderNotRegistered) {
		t.Fatalf("CheckEnforcementReady(nil): got %v, want ErrProviderNotRegistered", err)
	}

	// Valid reviewed hardened provider passes enforcement readiness.
	if err := CheckEnforcementReady(regProv, ReadinessRequest{
		RequiredOps: OpAllSecret,
		ModulusBits: 3072,
		Threshold:   2,
		Total:       3,
		Enforce:     true,
	}); err != nil {
		t.Fatalf("CheckEnforcementReady(reviewed, enforce=true): %v", err)
	}

	// Adversarial failure modes for CheckEnforcementReady under Enforce=true.
	cases := []struct {
		name   string
		mutate func(*Capabilities)
		req    ReadinessRequest
		want   error
	}{
		{
			name:   "nil_review",
			mutate: func(c *Capabilities) { c.Review = nil },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderNotReviewed,
		},
		{
			name:   "missing_reviewer",
			mutate: func(c *Capabilities) { c.Review.Reviewer = "" },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderNotReviewed,
		},
		{
			name:   "bad_sha256",
			mutate: func(c *Capabilities) { c.Review.ArtifactSHA256 = "not-hex" },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderNotReviewed,
		},
		{
			name:   "non_utc_reviewed_at",
			mutate: func(c *Capabilities) { c.Review.ReviewedAt = "2026-12-19T00:00:00-05:00" },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderNotReviewed,
		},
		{
			name:   "review_id_mismatch",
			mutate: func(c *Capabilities) { c.Review.Identity.ID = "other/id" },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderMismatch,
		},
		{
			name:   "revision_mismatch",
			mutate: func(c *Capabilities) { c.Review.Identity.Revision = "rev-old" },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderRevisionMismatch,
		},
		{
			name:   "wrong_platform",
			mutate: func(c *Capabilities) { c.Review.Platforms = []PlatformTarget{{GOOS: "plan9", GOARCH: "mips"}} },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderPlatformUnsupported,
		},
		{
			name:   "explicit_unsupported_platform",
			mutate: func(c *Capabilities) {},
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3072, Platform: PlatformTarget{GOOS: "windows", GOARCH: "386"}, Enforce: true},
			want:   ErrProviderPlatformUnsupported,
		},
		{
			name:   "uncovered_op_in_review",
			mutate: func(c *Capabilities) { c.Review.CoveredOps &^= OpThresholdPartialDecrypt },
			req:    ReadinessRequest{RequiredOps: OpThresholdPartialDecrypt, ModulusBits: 3072, Threshold: 2, Total: 3, Enforce: true},
			want:   ErrProviderOpUncovered,
		},
		{
			name:   "unknown_op_bit",
			mutate: func(c *Capabilities) {},
			req:    ReadinessRequest{RequiredOps: SecretOp(1 << 20), ModulusBits: 3072, Enforce: true},
			want:   ErrProviderOpUncovered,
		},
		{
			name:   "odd_modulus_bits",
			mutate: func(c *Capabilities) {},
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 3073, Enforce: true},
			want:   ErrProviderWidthUnsupported,
		},
		{
			name:   "modulus_exceeds_review_max",
			mutate: func(c *Capabilities) { c.Review.MaxModulusBits = 4096 },
			req:    ReadinessRequest{RequiredOps: OpPaillierKeyGen, ModulusBits: 8192, Enforce: true},
			want:   ErrProviderWidthUnsupported,
		},
		{
			name:   "threshold_parties_exceed_review_max",
			mutate: func(c *Capabilities) { c.Review.MaxThresholdParties = 3 },
			req:    ReadinessRequest{RequiredOps: OpThresholdKeyGen, ModulusBits: 3072, Threshold: 2, Total: 5, Enforce: true},
			want:   ErrProviderWidthUnsupported,
		},
		{
			name:   "insufficient_operand_bits_for_n2",
			mutate: func(c *Capabilities) { c.Review.MaxOperandBits = 8192 },
			req:    ReadinessRequest{RequiredOps: OpPaillierDecryptAndProve, ModulusBits: 3072, Enforce: true},
			want:   ErrProviderWidthUnsupported,
		},
		{
			name:   "insufficient_operand_bits_for_threshold_8192",
			mutate: func(c *Capabilities) { c.Review.MaxOperandBits = 16384 },
			req:    ReadinessRequest{RequiredOps: OpThresholdPartialDecrypt, ModulusBits: 8192, Threshold: 2, Total: 64, Enforce: true},
			want:   ErrProviderWidthUnsupported,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validReviewedCapabilities(hardID)
			tc.mutate(&c)
			p := &mockCustomProvider{caps: c, base: ref}
			err := CheckEnforcementReady(p, tc.req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestProviderOperationsBallotPrivacyAndUpgradeGuards(t *testing.T) {
	ref := ReferenceProvider()
	priv := sharedPaillier3072(t)
	pub, err := FromPublic(priv.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	if !priv.ProviderIdentity().Equal(ref.Capabilities().Identity) {
		t.Fatalf("NewPaillier did not bind reference identity: %+v", priv.ProviderIdentity())
	}
	if !pub.ProviderIdentity().IsZero() {
		t.Fatalf("FromPublic must have zero ProviderIdentity, got %+v", pub.ProviderIdentity())
	}
	if emptyPS := pub.PrivateState(); len(emptyPS.N) != 0 || len(emptyPS.Lambda) != 0 {
		t.Fatalf("public-only PrivateState must return empty without panicking, got %+v", emptyPS)
	}

	// PrivateState round-trip via Provider rejects empty or mismatched provider identity.
	ps := priv.PrivateState()
	if !ps.Provider.Equal(ref.Capabilities().Identity) {
		t.Fatalf("PrivateState missing ProviderIdentity: %+v", ps.Provider)
	}
	restored, err := ref.RestorePaillierPrivate(ps)
	if err != nil {
		t.Fatalf("RestorePaillierPrivate(valid): %v", err)
	}
	legacyEmpty := PrivateState{N: ps.N, Lambda: ps.Lambda, Mu: ps.Mu}
	if _, err := ref.RestorePaillierPrivate(legacyEmpty); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("RestorePaillierPrivate(empty provider): got %v, want ErrProviderMismatch", err)
	}
	if _, err := RestorePrivate(legacyEmpty); err != nil {
		t.Fatalf("legacy RestorePrivate(empty provider) broke compatibility: %v", err)
	}
	wrongProvPS := ps
	wrongProvPS.Provider = ProviderIdentity{ID: "other", Revision: "r1", Profile: ProfileHardenedCTReviewed}
	if _, err := RestorePrivate(wrongProvPS); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("RestorePrivate(foreign provider): got %v, want ErrProviderMismatch", err)
	}
	hardened := &mockCustomProvider{
		caps: validReviewedCapabilities(ProviderIdentity{ID: "nexum/he/hardened-upgrade", Revision: "r1", Profile: ProfileHardenedCTReviewed}),
		base: ref,
	}
	if _, err := hardened.RestorePaillierPrivate(ps); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("hardened provider allowed reference->hardened PrivateState upgrade: %v", err)
	}
	if _, err := hardened.Decrypt(restored, []byte{1}); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("cross-provider Decrypt: got %v, want ErrProviderMismatch", err)
	}

	// Provider-scoped EncryptAndProveBallot (single-choice + verification + homomorphic decrypt).
	req := BallotEncryptRequest{
		SingleChoice:       true,
		SingleChoiceDomain: []byte("accord|voter|single-choice"),
		Options: []BallotOptionEncryptSpec{
			{
				ApproveBit:      1,
				DissentBit:      0,
				ApproveDomain:   []byte("accord|voter|opt1|app"),
				DissentDomain:   []byte("accord|voter|opt1|dis"),
				ExclusiveDomain: []byte("accord|voter|opt1|excl"),
			},
			{
				ApproveBit:      0,
				DissentBit:      1,
				ApproveDomain:   []byte("accord|voter|opt2|app"),
				DissentDomain:   []byte("accord|voter|opt2|dis"),
				ExclusiveDomain: []byte("accord|voter|opt2|excl"),
			},
		},
	}
	res, err := ref.EncryptAndProveBallot(pub, req)
	if err != nil {
		t.Fatalf("EncryptAndProveBallot: %v", err)
	}
	if len(res.Options) != 2 || len(res.SingleChoiceProof) == 0 {
		t.Fatalf("unexpected ballot result shape: opts=%d sc=%d", len(res.Options), len(res.SingleChoiceProof))
	}
	prodApp := []byte{1}
	for i, optRes := range res.Options {
		if err := pub.VerifyBit(optRes.ApproveCT, optRes.ApproveProof, req.Options[i].ApproveDomain); err != nil {
			t.Fatalf("opt %d ApproveProof verify: %v", i, err)
		}
		if err := pub.VerifyBit(optRes.DissentCT, optRes.DissentProof, req.Options[i].DissentDomain); err != nil {
			t.Fatalf("opt %d DissentProof verify: %v", i, err)
		}
		exclCT, err := pub.Add(optRes.ApproveCT, optRes.DissentCT)
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.VerifyBit(exclCT, optRes.ExclusiveProof, req.Options[i].ExclusiveDomain); err != nil {
			t.Fatalf("opt %d ExclusiveProof verify: %v", i, err)
		}
		prodApp, err = pub.Add(prodApp, optRes.ApproveCT)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := pub.VerifyBit(prodApp, res.SingleChoiceProof, req.SingleChoiceDomain); err != nil {
		t.Fatalf("SingleChoiceProof verify: %v", err)
	}
	decApp0, proofApp0, err := ref.DecryptAndProve(restored, res.Options[0].ApproveCT)
	if err != nil || decApp0.Int64() != 1 {
		t.Fatalf("DecryptAndProve opt0: val=%v err=%v", decApp0, err)
	}
	if ok, err := pub.VerifyEqual(res.Options[0].ApproveCT, decApp0, proofApp0); err != nil || !ok {
		t.Fatalf("VerifyEqual after DecryptAndProve: ok=%v err=%v", ok, err)
	}

	// Single-choice equivocation (2 approvals) and invalid bit values fail closed.
	equivReq := req
	equivReq.Options = append([]BallotOptionEncryptSpec(nil), req.Options...)
	equivReq.Options[1].ApproveBit = 1
	equivReq.Options[1].DissentBit = 0
	if _, err := ref.EncryptAndProveBallot(pub, equivReq); !errors.Is(err, ErrEnc) {
		t.Fatalf("EncryptAndProveBallot accepted double approval in single-choice: %v", err)
	}

	// Threshold share restore rejects empty/mismatched provider identity.
	pk, shares := sharedThreshold2of3(t)
	if !shares[0].ProviderIdentity().Equal(ref.Capabilities().Identity) {
		t.Fatalf("threshold share missing provider identity: %+v", shares[0].ProviderIdentity())
	}
	if _, err := ref.RestoreThresholdKeyShare(pk, shares[0].Index, shares[0].ExportShareBytes(), ProviderIdentity{}); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("RestoreThresholdKeyShare empty ID: got %v, want ErrProviderMismatch", err)
	}
	if _, err := hardened.RestoreThresholdKeyShare(pk, shares[0].Index, shares[0].ExportShareBytes(), ref.Capabilities().Identity); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("hardened RestoreThresholdKeyShare with ref ID: got %v, want ErrProviderMismatch", err)
	}
	if _, err := hardened.PartialDecryptBatch(shares[0], nil); !errors.Is(err, ErrProviderMismatch) {
		t.Fatalf("cross-provider PartialDecryptBatch: got %v, want ErrProviderMismatch", err)
	}
}

func TestModExpPrivateAndNoRawProviderExports(t *testing.T) {
	// Ensure Provider interface exposes neither ModExp nor raw key byte accessors.
	provType := reflect.TypeOf((*Provider)(nil)).Elem()
	for i := range provType.NumMethod() {
		name := provType.Method(i).Name
		lower := strings.ToLower(name)
		if strings.Contains(lower, "modexp") || strings.Contains(lower, "raw") || strings.Contains(lower, "privatestate") || strings.Contains(lower, "exportshare") {
			t.Fatalf("Provider interface exposes forbidden method %q", name)
		}
	}

	// Parse production Go source files in internal/he to verify no exported ModExp symbol exists.
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob *.go: %v (%d files)", err, len(files))
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if fn.Name.IsExported() && strings.Contains(strings.ToLower(fn.Name.Name), "modexp") {
					t.Fatalf("exported ModExp symbol %q found in %s", fn.Name.Name, f)
				}
			}
		}
	}

	// Verify isolated secret scratch pool is distinct from public verification pool.
	if refSecretScratch == nil || &refSecretScratch.ints == &bigIntPool || &refSecretScratch.bytes == &byteBufPool || &refSecretScratch.hashers == &sha256Pool {
		t.Fatal("refSecretScratch not isolated from public verification pools")
	}
}

type stubKeyBaseProvider struct {
	caps        Capabilities
	templateKey *Paillier
	templatePK  *ThresholdPublicKey
	templateSh  []*ThresholdKeyShare
}

func (s *stubKeyBaseProvider) Capabilities() Capabilities { return s.caps.Clone() }
func (s *stubKeyBaseProvider) GeneratePaillier(bits int) (*Paillier, error) {
	return &Paillier{
		n:                new(big.Int).Set(s.templateKey.n),
		n2:               new(big.Int).Set(s.templateKey.n2),
		g:                new(big.Int).Set(s.templateKey.g),
		gInv:             new(big.Int).Set(s.templateKey.gInv),
		nLen:             s.templateKey.nLen,
		n2Len:            s.templateKey.n2Len,
		lambda:           new(big.Int).Set(s.templateKey.lambda),
		mu:               new(big.Int).Set(s.templateKey.mu),
		providerIdentity: s.caps.Identity,
		scratch:          refSecretScratch,
	}, nil
}
func (s *stubKeyBaseProvider) RestorePaillierPrivate(state PrivateState) (*Paillier, error) {
	return nil, ErrProviderMismatch
}
func (s *stubKeyBaseProvider) Encrypt(pub *Paillier, m *big.Int) ([]byte, error) {
	return pub.Encrypt(m)
}
func (s *stubKeyBaseProvider) EncryptWithR(pub *Paillier, m, r *big.Int) ([]byte, error) {
	return pub.EncryptWithR(m, r)
}
func (s *stubKeyBaseProvider) MulUnits(pub *Paillier, r1, r2 *big.Int) (*big.Int, error) {
	return ReferenceProvider().MulUnits(pub, r1, r2)
}
func (s *stubKeyBaseProvider) ProveBit(pub *Paillier, ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	return pub.ProveBit(ct, r, bit, domain)
}
func (s *stubKeyBaseProvider) EncryptAndProveBallot(pub *Paillier, req BallotEncryptRequest) (*BallotEncryptResult, error) {
	return nil, ErrEnc
}
func (s *stubKeyBaseProvider) Decrypt(priv *Paillier, ct []byte) (*big.Int, error) {
	return priv.Decrypt(ct)
}
func (s *stubKeyBaseProvider) DecryptAndProve(priv *Paillier, ct []byte) (*big.Int, []byte, error) {
	return priv.DecryptAndProve(ct)
}
func (s *stubKeyBaseProvider) ProveEqual(priv *Paillier, ct []byte, m, r *big.Int) ([]byte, error) {
	return priv.ProveEqual(ct, m, r)
}
func (s *stubKeyBaseProvider) GenerateThresholdKey(params ThresholdParams) (*ThresholdPublicKey, []*ThresholdKeyShare, error) {
	shares := make([]*ThresholdKeyShare, params.Total)
	for i := range shares {
		src := s.templateSh[i%len(s.templateSh)]
		shares[i] = &ThresholdKeyShare{
			Index:            i + 1,
			Public:           s.templatePK.Clone(),
			share:            new(big.Int).Set(src.share),
			providerIdentity: s.caps.Identity,
			scratch:          refSecretScratch,
		}
	}
	pk := s.templatePK.Clone()
	pk.Threshold = params.Threshold
	pk.Total = params.Total
	return pk, shares, nil
}
func (s *stubKeyBaseProvider) RestoreThresholdKeyShare(pk *ThresholdPublicKey, index int, shareBytes []byte, id ProviderIdentity) (*ThresholdKeyShare, error) {
	return nil, ErrProviderMismatch
}
func (s *stubKeyBaseProvider) VerifyKeyShare(pk *ThresholdPublicKey, share *ThresholdKeyShare) error {
	return VerifyKeyShare(pk, share)
}
func (s *stubKeyBaseProvider) PartialDecryptBatch(share *ThresholdKeyShare, reqs []ThresholdPartialRequest) ([]*ThresholdPartialShare, error) {
	return share.PartialDecryptBatch(reqs)
}
func (s *stubKeyBaseProvider) WipeScalar(x *big.Int) { wipeDealerBigInt("stub_scalar", x) }

func TestPoolIsolationExposureOverflowReconfigAndClose(t *testing.T) {
	t.Parallel()
	baseKey := sharedPaillier3072(t)
	basePK, baseShares := sharedThreshold2of3(t)
	ref := ReferenceProvider()

	idA := ProviderIdentity{ID: "prov/a", Revision: "r1", Profile: ProfileHardenedCTReviewed}
	idARev2 := ProviderIdentity{ID: "prov/a", Revision: "r2", Profile: ProfileHardenedCTReviewed}
	idB := ProviderIdentity{ID: "prov/b", Revision: "r1", Profile: ProfileReferenceUnreviewed}

	provA := &stubKeyBaseProvider{caps: validReviewedCapabilities(idA), templateKey: baseKey, templatePK: basePK, templateSh: baseShares}
	provARev2 := &stubKeyBaseProvider{caps: validReviewedCapabilities(idARev2), templateKey: baseKey, templatePK: basePK, templateSh: baseShares}
	provB := &stubKeyBaseProvider{
		caps: Capabilities{
			Identity:            idB,
			SupportedOps:        OpAllSecret,
			MinModulusBits:      3072,
			MaxModulusBits:      8192,
			MaxThresholdParties: 64,
			MaxOperandBits:      17068,
		},
		templateKey: baseKey, templatePK: basePK, templateSh: baseShares,
	}

	pPool := NewPaillierKeyPool(2, 4)
	// Enforce=true must fail closed BEFORE keygen on unreviewed providers.
	if err := pPool.Warm(ref, 3072, 1, true); !errors.Is(err, ErrProviderNotReviewed) {
		t.Fatalf("PaillierKeyPool.Warm(ref, enforce=true): got %v, want ErrProviderNotReviewed", err)
	}
	if _, err := pPool.Acquire(provB, 3072, true); !errors.Is(err, ErrProviderNotReviewed) {
		t.Fatalf("PaillierKeyPool.Acquire(unreviewed, enforce=true): got %v, want ErrProviderNotReviewed", err)
	}

	// Warm provA, provARev2, provB separately and verify bucket isolation.
	if err := pPool.Warm(provA, 3072, 2, true); err != nil {
		t.Fatalf("Warm(provA): %v", err)
	}
	if err := pPool.Warm(provARev2, 3072, 1, true); err != nil {
		t.Fatalf("Warm(provARev2): %v", err)
	}
	if err := pPool.Warm(provB, 3072, 1, false); err != nil {
		t.Fatalf("Warm(provB): %v", err)
	}
	if pPool.AvailableFor(idA, 3072) != 2 || pPool.AvailableFor(idARev2, 3072) != 1 || pPool.AvailableFor(idB, 3072) != 1 {
		t.Fatalf("unexpected bucket isolation counts: A=%d A2=%d B=%d",
			pPool.AvailableFor(idA, 3072), pPool.AvailableFor(idARev2, 3072), pPool.AvailableFor(idB, 3072))
	}

	// Acquiring from provA gets provA's key only; releasing exposed/mismatched/wiped wipes & rejects.
	kA, err := pPool.Acquire(provA, 3072, true)
	if err != nil || !kA.ProviderIdentity().Equal(idA) {
		t.Fatalf("Acquire(provA): key=%+v err=%v", kA, err)
	}
	if err := pPool.Release(provARev2, kA); !errors.Is(err, ErrProviderMismatch) || !kA.IsWiped() {
		t.Fatalf("Release across revision must wipe and fail mismatch: err=%v wiped=%v", err, kA.IsWiped())
	}

	kExp, err := pPool.Acquire(provA, 3072, true)
	if err != nil {
		t.Fatal(err)
	}
	kExp.MarkExposed()
	if err := pPool.Release(provA, kExp); !errors.Is(err, ErrKeyExposed) || !kExp.IsWiped() {
		t.Fatalf("Release exposed key must wipe and fail ErrKeyExposed: err=%v wiped=%v", err, kExp.IsWiped())
	}
	if err := pPool.Release(provA, kExp); !errors.Is(err, ErrKeyWiped) {
		t.Fatalf("Release wiped key: got %v, want ErrKeyWiped", err)
	}

	// Overflow synchronously wipes extra key.
	k1, _ := provA.GeneratePaillier(3072)
	k2, _ := provA.GeneratePaillier(3072)
	k3, _ := provA.GeneratePaillier(3072)
	_ = pPool.Release(provA, k1)
	_ = pPool.Release(provA, k2)
	_ = pPool.Release(provA, k3)
	if !k3.IsWiped() {
		t.Fatal("overflow key was not wiped synchronously on Release")
	}
	if st := pPool.Stats(); st.WipedOnOverflow != 1 {
		t.Fatalf("WipedOnOverflow = %d, want 1", st.WipedOnOverflow)
	}

	// Reconfigure synchronously wipes excess buckets and per-bucket entries.
	pPool.Reconfigure(1, 2)
	if !k2.IsWiped() {
		t.Fatal("reconfigure did not synchronously wipe evicted excess key")
	}
	if st := pPool.Stats(); st.WipedOnReconfig < 2 {
		t.Fatalf("WipedOnReconfig = %d, want >= 2", st.WipedOnReconfig)
	}

	// Close synchronously drains and wipes remaining keys and rejects further Acquire.
	pPool.Close()
	if !k1.IsWiped() {
		t.Fatal("Close did not synchronously wipe remaining pooled key")
	}
	if _, err := pPool.Acquire(provA, 3072, true); !errors.Is(err, errPoolClosed) {
		t.Fatalf("Acquire after Close: got %v, want errPoolClosed", err)
	}

	// ThresholdDealerPool isolation, exposure fence, disposal hooks, reconfig & close.
	dPool := NewThresholdDealerPool(2, 4)
	params23 := ThresholdParams{Bits: 3072, Threshold: 2, Total: 3}
	params35 := ThresholdParams{Bits: 3072, Threshold: 3, Total: 5}
	if err := dPool.Warm(ref, params23, 1, true); !errors.Is(err, ErrProviderNotReviewed) {
		t.Fatalf("ThresholdDealerPool.Warm(ref, enforce=true): got %v, want ErrProviderNotReviewed", err)
	}
	if err := dPool.Warm(provA, params23, 2, true); err != nil {
		t.Fatalf("Warm(provA, 2/3): %v", err)
	}
	if err := dPool.Warm(provA, params35, 1, true); err != nil {
		t.Fatalf("Warm(provA, 3/5): %v", err)
	}
	if err := dPool.Warm(provARev2, params23, 1, true); err != nil {
		t.Fatalf("Warm(provARev2, 2/3): %v", err)
	}
	if dPool.AvailableFor(idA, params23) != 2 || dPool.AvailableFor(idA, params35) != 1 || dPool.AvailableFor(idARev2, params23) != 1 {
		t.Fatalf("threshold pool buckets leaked across identity/params")
	}

	dExp, err := dPool.Acquire(provA, params23, true)
	if err != nil {
		t.Fatal(err)
	}
	var hookEvents []DealerDisposalEvent
	dExp.SetDisposalHook(func(ev DealerDisposalEvent) {
		hookEvents = append(hookEvents, ev)
	})
	_ = dExp.PublicKey() // marks exposed
	if err := dPool.Release(provA, dExp); !errors.Is(err, ErrKeyExposed) || !dExp.IsAborted() {
		t.Fatalf("Release exposed dealer: err=%v aborted=%v", err, dExp.IsAborted())
	}
	if len(hookEvents) != 1 || hookEvents[0].Reason != "exposed" || hookEvents[0].WipedShares != 3 {
		t.Fatalf("unexpected disposal event on exposed dealer: %+v", hookEvents)
	}

	// Complete detachment vs partial abort disposal events.
	dComplete, err := dPool.Acquire(provA, params23, true)
	if err != nil {
		t.Fatal(err)
	}
	var compEvents []DealerDisposalEvent
	dComplete.SetDisposalHook(func(ev DealerDisposalEvent) {
		compEvents = append(compEvents, ev)
	})
	for idx := 1; idx <= 3; idx++ {
		if _, err := dComplete.DetachShare(idx); err != nil {
			t.Fatalf("DetachShare(%d): %v", idx, err)
		}
	}
	if _, err := dComplete.DetachShare(1); !errors.Is(err, ErrKeyWiped) {
		t.Fatalf("DetachShare after complete: got %v, want ErrKeyWiped", err)
	}
	if len(compEvents) != 1 || compEvents[0].Reason != "completed" || compEvents[0].DetachedShares != 3 || compEvents[0].WipedShares != 0 {
		t.Fatalf("unexpected completion disposal event: %+v", compEvents)
	}

	dPartial, err := NewThresholdDealerWithHook(provA, params23, true, func(ev DealerDisposalEvent) {
		compEvents = append(compEvents, ev)
	})
	if err != nil {
		t.Fatal(err)
	}
	sh1, err := dPartial.DetachShare(1)
	if err != nil {
		t.Fatal(err)
	}
	dPartial.Abort()
	dPartial.Abort() // idempotent
	if len(compEvents) != 2 || compEvents[1].Reason != "aborted" || compEvents[1].DetachedShares != 1 || compEvents[1].WipedShares != 2 {
		t.Fatalf("unexpected partial abort disposal event: %+v", compEvents)
	}
	if sh1.IsWiped() {
		t.Fatal("already detached share should remain usable after dealer Abort")
	}
	sh1.Wipe()

	dPool.Reconfigure(1, 2)
	dPool.Close()
	if st := dPool.Stats(); !st.Closed || st.Available != 0 || st.WipedOnReconfig+st.WipedOnClose < 2 {
		t.Fatalf("unexpected ThresholdDealerPool stats after Reconfigure+Close: %+v", st)
	}
}

func TestDeterministicDealerIntermediateCleanup(t *testing.T) {
	var mu sync.Mutex
	counts := make(map[string]int)
	unzeroed := 0
	hook := func(rec intermediateWipeRecord) {
		mu.Lock()
		counts[rec.Tag]++
		if !rec.Zeroed {
			unzeroed++
		}
		mu.Unlock()
	}
	intermediateWipeHook.Store(&hook)
	defer intermediateWipeHook.Store(nil)

	ref := ReferenceProvider()

	// 1) Paillier keygen wipes p, q, p-1, q-1, x, L, lcm_prod.
	pKey, err := ref.GeneratePaillier(3072)
	if err != nil {
		t.Fatalf("GeneratePaillier: %v", err)
	}
	for _, tag := range []string{
		"paillier_keygen_p", "paillier_keygen_q",
		"paillier_keygen_pm1", "paillier_keygen_qm1",
		"paillier_keygen_x", "paillier_keygen_L", "paillier_keygen_lcm_prod",
	} {
		if counts[tag] == 0 {
			t.Fatalf("expected %s intermediate wipe during GeneratePaillier", tag)
		}
	}

	// 2) Failed RestorePrivate wipes lambda, mu, x, L.
	ps := pKey.PrivateState()
	badPS := PrivateState{N: ps.N, Lambda: ps.Lambda, Mu: []byte{1}, Provider: ps.Provider}
	if _, err := ref.RestorePaillierPrivate(badPS); err == nil {
		t.Fatal("expected RestorePaillierPrivate failure on bogus Mu")
	}
	for _, tag := range []string{"paillier_restore_lambda", "paillier_restore_mu", "paillier_restore_x", "paillier_restore_L"} {
		if counts[tag] == 0 {
			t.Fatalf("expected %s wipe on failed RestorePaillierPrivate", tag)
		}
	}

	// 3) Threshold dealer keygen wipes safe-prime & Shamir master intermediates.
	_, shares, err := ref.GenerateThresholdKey(ThresholdParams{Bits: 3072, Threshold: 2, Total: 3})
	if err != nil {
		t.Fatalf("GenerateThresholdKey: %v", err)
	}
	for _, tag := range []string{
		"threshold_safeprime_cand", "threshold_safeprime_pcand",
		"threshold_keygen_p", "threshold_keygen_pprime",
		"threshold_keygen_q", "threshold_keygen_qprime",
		"threshold_keygen_m", "threshold_keygen_minv",
		"threshold_keygen_d", "threshold_keygen_nm",
		"threshold_keygen_p2", "threshold_keygen_q2",
		"threshold_keygen_coeff", "threshold_keygen_commit_exp", "threshold_keygen_vkey_exp",
	} {
		if counts[tag] == 0 {
			t.Fatalf("expected %s intermediate wipe during GenerateThresholdKey", tag)
		}
	}
	for _, sh := range shares {
		sh.Wipe()
	}

	// 4) EncryptAndProveBallot wipes all blinding scalars on success AND partial failure.
	pub, err := FromPublic(pKey.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	beforeAppR := counts["ballot_app_r"]
	_, err = ref.EncryptAndProveBallot(pub, BallotEncryptRequest{
		SingleChoice:       true,
		SingleChoiceDomain: []byte("cleanup-sc"),
		Options: []BallotOptionEncryptSpec{
			{ApproveBit: 1, DissentBit: 0, ApproveDomain: []byte("a1"), DissentDomain: []byte("d1"), ExclusiveDomain: []byte("e1")},
			{ApproveBit: 0, DissentBit: 0, ApproveDomain: []byte("a2"), DissentDomain: []byte("d2"), ExclusiveDomain: []byte("e2")},
		},
	})
	if err != nil {
		t.Fatalf("EncryptAndProveBallot: %v", err)
	}
	if counts["ballot_app_r"]-beforeAppR < 2 || counts["ballot_dis_r"] < 2 || counts["ballot_excl_r"] < 2 || counts["ballot_prod_approve_r"] == 0 {
		t.Fatalf("missing ballot scalar wipes: %+v", counts)
	}

	// 5) Wipe Paillier key and check WipeScalar.
	scalar := new(big.Int).SetInt64(0x123456789)
	ref.WipeScalar(scalar)
	if scalar.Sign() != 0 {
		t.Fatal("WipeScalar did not zero scalar")
	}
	pKey.Wipe()
	if counts["paillier_lambda"] == 0 || counts["paillier_mu"] == 0 {
		t.Fatalf("Paillier.Wipe did not wipe lambda/mu: %+v", counts)
	}
	if unzeroed != 0 {
		t.Fatalf("observed %d intermediate wipe events with non-zero backing words", unzeroed)
	}
}

func TestRevokeDrainWipeConcurrentRace(t *testing.T) {
	ref := ReferenceProvider()
	priv, err := ref.GeneratePaillier(3072)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := ref.Encrypt(priv, big.NewInt(19))
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent Decrypt / DecryptAndProve vs Wipe must not race and must drain cleanly.
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 6 {
				m, _, dErr := priv.DecryptAndProve(ct)
				if dErr == nil {
					if m.Int64() != 19 {
						t.Errorf("wrong plaintext %v", m)
					}
					continue
				}
				if !errors.Is(dErr, ErrKeyWiped) {
					t.Errorf("unexpected DecryptAndProve err after wipe: %v", dErr)
				}
			}
		}()
	}
	runtime.Gosched()
	priv.Wipe()
	priv.Wipe() // idempotent
	wg.Wait()

	if !priv.IsWiped() || len(priv.PrivateState().Lambda) != 0 {
		t.Fatal("wiped Paillier key still exposed state")
	}
	if _, err := priv.Decrypt(ct); !errors.Is(err, ErrKeyWiped) || !errors.Is(err, ErrDec) {
		t.Fatalf("Decrypt after Wipe: got %v, want ErrDec+ErrKeyWiped", err)
	}
	if _, _, err := priv.DecryptAndProve(ct); !errors.Is(err, ErrKeyWiped) || !errors.Is(err, ErrDec) {
		t.Fatalf("DecryptAndProve after Wipe: got %v, want ErrDec+ErrKeyWiped", err)
	}
	if _, err := priv.ProveEqual(ct, big.NewInt(19), big.NewInt(2)); !errors.Is(err, ErrKeyWiped) || !errors.Is(err, ErrEnc) {
		t.Fatalf("ProveEqual after Wipe: got %v, want ErrEnc+ErrKeyWiped", err)
	}

	// Concurrent PartialDecrypt / PartialDecryptBatch / VerifyKeyShare vs ThresholdKeyShare.Wipe.
	pk, shares := sharedThreshold2of3(t)
	shCopy, err := ref.RestoreThresholdKeyShare(pk, shares[0].Index, shares[0].ExportShareBytes(), ref.Capabilities().Identity)
	if err != nil {
		t.Fatal(err)
	}
	tCT, err := pk.Encrypt(big.NewInt(7))
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContextDigest("concurrent-wipe")
	var shWG sync.WaitGroup
	for range 6 {
		shWG.Add(1)
		go func() {
			defer shWG.Done()
			for range 6 {
				_, pErr := shCopy.PartialDecrypt(tCT, ctx)
				if pErr != nil && (!errors.Is(pErr, ErrKeyWiped) || !errors.Is(pErr, ErrThresholdKeyShare)) {
					t.Errorf("unexpected PartialDecrypt err after wipe: %v", pErr)
				}
				if vErr := VerifyKeyShare(pk, shCopy); vErr != nil && (!errors.Is(vErr, ErrKeyWiped) || !errors.Is(vErr, ErrThresholdKeyShare)) {
					t.Errorf("unexpected VerifyKeyShare err after wipe: %v", vErr)
				}
			}
		}()
	}
	runtime.Gosched()
	shCopy.Wipe()
	shCopy.Wipe()
	shWG.Wait()

	if !shCopy.IsWiped() || shCopy.ExportShareBytes() != nil {
		t.Fatal("wiped ThresholdKeyShare still exported share bytes")
	}
	if _, err := shCopy.PartialDecrypt(tCT, ctx); !errors.Is(err, ErrKeyWiped) || !errors.Is(err, ErrThresholdKeyShare) {
		t.Fatalf("PartialDecrypt after Wipe: got %v, want ErrThresholdKeyShare+ErrKeyWiped", err)
	}
	if _, err := shCopy.PartialDecryptBatch([]ThresholdPartialRequest{{Ciphertext: tCT, ContextDigest: ctx}}); !errors.Is(err, ErrKeyWiped) || !errors.Is(err, ErrThresholdKeyShare) {
		t.Fatalf("PartialDecryptBatch after Wipe: got %v, want ErrThresholdKeyShare+ErrKeyWiped", err)
	}

	// Concurrent ThresholdDealer DetachShare vs Abort must fire disposal hook exactly once without lock-order deadlock.
	stub := &stubKeyBaseProvider{
		caps:       validReviewedCapabilities(ProviderIdentity{ID: "prov/race-dealer", Revision: "r1", Profile: ProfileHardenedCTReviewed}),
		templatePK: pk,
		templateSh: shares,
	}
	for range 16 {
		var hookCalls atomic.Int32
		var lastEvent DealerDisposalEvent
		dealer, err := NewThresholdDealerWithHook(stub, ThresholdParams{Bits: 3072, Threshold: 2, Total: 3}, true, func(ev DealerDisposalEvent) {
			hookCalls.Add(1)
			lastEvent = ev
		})
		if err != nil {
			t.Fatal(err)
		}
		var dWG sync.WaitGroup
		detached := make(chan *ThresholdKeyShare, 3)
		for idx := 1; idx <= 3; idx++ {
			dWG.Add(1)
			go func(i int) {
				defer dWG.Done()
				if sh, dErr := dealer.DetachShare(i); dErr == nil {
					detached <- sh
				}
			}(idx)
		}
		dWG.Add(1)
		go func() {
			defer dWG.Done()
			dealer.Abort()
		}()
		dWG.Wait()
		close(detached)
		detachedCount := 0
		for sh := range detached {
			detachedCount++
			sh.Wipe()
		}
		if hookCalls.Load() != 1 {
			t.Fatalf("dealer disposal hook fired %d times, want 1", hookCalls.Load())
		}
		if lastEvent.DetachedShares+lastEvent.WipedShares != 3 || lastEvent.DetachedShares != detachedCount {
			t.Fatalf("inconsistent disposal accounting: event=%+v detached=%d", lastEvent, detachedCount)
		}
	}
}
