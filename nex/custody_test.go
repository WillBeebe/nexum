package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

const (
	testCustodyHardenedOKID          = "nexum/he/test-custody-hardened-ok"
	testCustodyHardenedBadRevID      = "nexum/he/test-custody-hardened-bad-rev"
	testCustodyHardenedWrongPlatID   = "nexum/he/test-custody-hardened-wrong-platform"
	testCustodyHardenedUncoveredOpID = "nexum/he/test-custody-hardened-uncovered-op"
	testCustodyHardenedNarrowWidthID = "nexum/he/test-custody-hardened-narrow-width"
)

type custodyTestProvider struct {
	caps         he.Capabilities
	base         he.Provider
	encryptCalls atomic.Int32
	keygenCalls  atomic.Int32
}

func (p *custodyTestProvider) Capabilities() he.Capabilities { return p.caps.Clone() }

func (p *custodyTestProvider) GeneratePaillier(bits int) (*he.Paillier, error) {
	p.keygenCalls.Add(1)
	// Intentionally delegates to ReferenceProvider without being able to forge
	// providerIdentity across package he's internal boundary; used to verify
	// anti-relabeling enforcement in NewSealedTallyKeyWithProvider / Acquire.
	return p.base.GeneratePaillier(bits)
}

func (p *custodyTestProvider) RestorePaillierPrivate(state he.PrivateState) (*he.Paillier, error) {
	return nil, he.ErrProviderMismatch
}

func (p *custodyTestProvider) Encrypt(pub *he.Paillier, m *big.Int) ([]byte, error) {
	return p.base.Encrypt(pub, m)
}

func (p *custodyTestProvider) EncryptWithR(pub *he.Paillier, m, r *big.Int) ([]byte, error) {
	return p.base.EncryptWithR(pub, m, r)
}

func (p *custodyTestProvider) MulUnits(pub *he.Paillier, r1, r2 *big.Int) (*big.Int, error) {
	return p.base.MulUnits(pub, r1, r2)
}

func (p *custodyTestProvider) ProveBit(pub *he.Paillier, ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	return p.base.ProveBit(pub, ct, r, bit, domain)
}

func (p *custodyTestProvider) EncryptAndProveBallot(pub *he.Paillier, req he.BallotEncryptRequest) (*he.BallotEncryptResult, error) {
	p.encryptCalls.Add(1)
	return p.base.EncryptAndProveBallot(pub, req)
}

func (p *custodyTestProvider) Decrypt(priv *he.Paillier, ct []byte) (*big.Int, error) {
	return nil, he.ErrProviderMismatch
}

func (p *custodyTestProvider) DecryptAndProve(priv *he.Paillier, ct []byte) (*big.Int, []byte, error) {
	return nil, nil, he.ErrProviderMismatch
}

func (p *custodyTestProvider) ProveEqual(priv *he.Paillier, ct []byte, m, r *big.Int) ([]byte, error) {
	return nil, he.ErrProviderMismatch
}

func (p *custodyTestProvider) GenerateThresholdKey(params he.ThresholdParams) (*he.ThresholdPublicKey, []*he.ThresholdKeyShare, error) {
	p.keygenCalls.Add(1)
	return p.base.GenerateThresholdKey(params)
}

func (p *custodyTestProvider) RestoreThresholdKeyShare(pk *he.ThresholdPublicKey, index int, shareBytes []byte, id he.ProviderIdentity) (*he.ThresholdKeyShare, error) {
	return nil, he.ErrProviderMismatch
}

func (p *custodyTestProvider) VerifyKeyShare(pk *he.ThresholdPublicKey, share *he.ThresholdKeyShare) error {
	return p.base.VerifyKeyShare(pk, share)
}

func (p *custodyTestProvider) PartialDecryptBatch(share *he.ThresholdKeyShare, reqs []he.ThresholdPartialRequest) ([]*he.ThresholdPartialShare, error) {
	return nil, he.ErrProviderMismatch
}

func (p *custodyTestProvider) WipeScalar(x *big.Int) { p.base.WipeScalar(x) }

var (
	custodyTestProvidersOnce sync.Once
	custodyHardenedOKProv    *custodyTestProvider
)

func registerCustodyTestProviders(t *testing.T) *custodyTestProvider {
	t.Helper()
	custodyTestProvidersOnce.Do(func() {
		makeCaps := func(id, rev string, ops he.SecretOp, maxBits int, plats []he.PlatformTarget, reviewRev string) he.Capabilities {
			sum := sha256.Sum256([]byte(id + "@" + rev))
			maxOpBits := he.RequiredMaxOperandBits(maxBits, he.MaxThresholdParties, he.OpAllSecret) + 8
			ident := he.ProviderIdentity{
				ID:       id,
				Revision: rev,
				Profile:  he.ProfileHardenedCTReviewed,
			}
			revIdent := ident
			revIdent.Revision = reviewRev
			return he.Capabilities{
				Identity:            ident,
				SupportedOps:        he.OpAllSecret,
				MinModulusBits:      he.MinPaillierBits,
				MaxModulusBits:      maxBits,
				MaxThresholdParties: he.MaxThresholdParties,
				MaxOperandBits:      maxOpBits,
				Review: &he.ReviewAttestation{
					Identity:            revIdent,
					ArtifactSHA256:      hex.EncodeToString(sum[:]),
					Reviewer:            "independent-crypto-audit",
					ReviewedAt:          "2026-12-19T00:00:00Z",
					ReportRef:           "audit/2026/nex-custody-ct",
					CoveredOps:          ops,
					MinModulusBits:      he.MinPaillierBits,
					MaxModulusBits:      maxBits,
					MaxThresholdParties: he.MaxThresholdParties,
					MaxOperandBits:      maxOpBits,
					Platforms:           plats,
				},
			}
		}
		curPlat := []he.PlatformTarget{he.CurrentPlatformTarget()}
		custodyHardenedOKProv = &custodyTestProvider{
			caps: makeCaps(testCustodyHardenedOKID, "ct-v1", he.OpAllSecret, he.MaxPaillierBits, curPlat, "ct-v1"),
			base: he.ReferenceProvider(),
		}
		provs := []*custodyTestProvider{
			custodyHardenedOKProv,
			{
				caps: makeCaps(testCustodyHardenedBadRevID, "ct-v2", he.OpAllSecret, he.MaxPaillierBits, curPlat, "ct-v1-stale"),
				base: he.ReferenceProvider(),
			},
			{
				caps: makeCaps(testCustodyHardenedWrongPlatID, "ct-v1", he.OpAllSecret, he.MaxPaillierBits, []he.PlatformTarget{{GOOS: "plan9", GOARCH: "mips"}}, "ct-v1"),
				base: he.ReferenceProvider(),
			},
			{
				caps: makeCaps(testCustodyHardenedUncoveredOpID, "ct-v1", he.OpAllSecret&^he.OpThresholdPartialDecrypt, he.MaxPaillierBits, curPlat, "ct-v1"),
				base: he.ReferenceProvider(),
			},
			{
				caps: makeCaps(testCustodyHardenedNarrowWidthID, "ct-v1", he.OpAllSecret, 4096, curPlat, "ct-v1"),
				base: he.ReferenceProvider(),
			},
		}
		for _, p := range provs {
			if err := he.RegisterProvider(p); err != nil {
				panic(fmt.Sprintf("register test custody provider %s: %v", p.caps.Identity.ID, err))
			}
		}
	})
	return custodyHardenedOKProv
}

type custodyActor struct {
	id  Identity
	pub Public
}

func newCustodyActor(t *testing.T) custodyActor {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	return custodyActor{id: id, pub: pub}
}

func newCustodyOption(id, title string, priority uint32) AccordOption {
	return AccordOption{
		ID:       id,
		Title:    title,
		Priority: priority,
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: "continue",
			ActionHash:  Hash("custody-action:" + id + ":" + title),
		},
	}
}

func TestCustodyNoInternalHELeakAndRedaction(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "custody.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse custody.go: %v", err)
	}

	containsHEIdent := func(expr ast.Expr) bool {
		found := false
		ast.Inspect(expr, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "he" {
					found = true
					return false
				}
			}
			return !found
		})
		return found
	}

	forbiddenExported := map[string]bool{
		"ModExp":           true,
		"ExportShareBytes": true,
		"RawBytes":         true,
		"Lambda":           true,
		"Mu":               true,
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if !ast.IsExported(d.Name.Name) {
				continue
			}
			if forbiddenExported[d.Name.Name] {
				t.Fatalf("forbidden exported symbol %q in custody.go", d.Name.Name)
			}
			if d.Recv != nil {
				for _, f := range d.Recv.List {
					if containsHEIdent(f.Type) {
						t.Fatalf("exported method %s receiver leaks internal/he type", d.Name.Name)
					}
				}
			}
			if d.Type.Params != nil {
				for _, f := range d.Type.Params.List {
					if containsHEIdent(f.Type) {
						t.Fatalf("exported func %s parameter leaks internal/he type", d.Name.Name)
					}
				}
			}
			if d.Type.Results != nil {
				for _, f := range d.Type.Results.List {
					if containsHEIdent(f.Type) {
						t.Fatalf("exported func %s result leaks internal/he type", d.Name.Name)
					}
				}
			}
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts := spec.(*ast.TypeSpec)
				if !ast.IsExported(ts.Name.Name) {
					continue
				}
				switch st := ts.Type.(type) {
				case *ast.StructType:
					for _, f := range st.Fields.List {
						for _, nm := range f.Names {
							if ast.IsExported(nm.Name) && containsHEIdent(f.Type) {
								t.Fatalf("exported struct field %s.%s leaks internal/he type", ts.Name.Name, nm.Name)
							}
						}
					}
				default:
					if containsHEIdent(ts.Type) {
						t.Fatalf("exported type %s leaks internal/he type", ts.Name.Name)
					}
				}
			}
		}
	}

	// Verify dealer and share handles redact all string/JSON/text projections (nil and non-nil).
	var nilDealer *ThresholdDealerHandle
	var nilShare *ThresholdShareHandle
	nonNilDealer := &ThresholdDealerHandle{}
	nonNilShare := &ThresholdShareHandle{}
	for _, s := range []string{
		fmt.Sprintf("%v|%#v", nilDealer, nilDealer),
		fmt.Sprintf("%v|%#v", nonNilDealer, nonNilDealer),
		fmt.Sprintf("%v|%#v", nilShare, nilShare),
		fmt.Sprintf("%v|%#v", nonNilShare, nonNilShare),
	} {
		if !strings.Contains(s, "redacted") {
			t.Fatalf("handle redaction failed: %q", s)
		}
	}
	if _, err := json.Marshal(nonNilDealer); err == nil {
		t.Fatalf("expected json.Marshal on non-nil dealer handle to fail")
	}
	if _, err := nilDealer.MarshalJSON(); err == nil {
		t.Fatalf("expected nilDealer.MarshalJSON() to fail")
	}
	if _, err := nonNilDealer.MarshalText(); err == nil {
		t.Fatalf("expected MarshalText on dealer handle to fail")
	}
	if _, err := json.Marshal(nonNilShare); err == nil {
		t.Fatalf("expected json.Marshal on non-nil share handle to fail")
	}
	if _, err := nilShare.MarshalJSON(); err == nil {
		t.Fatalf("expected nilShare.MarshalJSON() to fail")
	}
	if _, err := nonNilShare.MarshalText(); err == nil {
		t.Fatalf("expected MarshalText on share handle to fail")
	}
}

func TestCustodyHEProviderReadinessAndEnforcementGate(t *testing.T) {
	registerCustodyTestProviders(t)

	defID := DefaultHEProviderIdentity()
	if !defID.Valid() || defID.ID != HEProviderIDReferenceMathBig || defID.Profile != HEProviderProfileReferenceUnreviewed {
		t.Fatalf("unexpected DefaultHEProviderIdentity: %+v", defID)
	}
	if !defID.Equal(defID) || defID.IsZero() {
		t.Fatalf("DefaultHEProviderIdentity helpers broken: %+v", defID)
	}

	wantPlat := runtime.GOOS + "/" + runtime.GOARCH

	// 1. Public mode requires zero provider even under Enforce=true and missing provider.
	rPub, err := ValidateHEProviderReadiness("nexum/he/nonexistent", HECustodyRequirement{
		Mode:        BallotPrivacyPublic,
		ModulusBits: 1024, // ignored when RequiredSecretOps()==0
		Enforce:     true,
	})
	if err != nil {
		t.Fatalf("public mode unexpectedly failed: %v", err)
	}
	if !rPub.EnforceEligible || rPub.BlockerCode != "" || !rPub.Identity.IsZero() || rPub.Platform != wantPlat {
		t.Fatalf("unexpected public readiness: %+v", rPub)
	}

	// 2. Public mode with contradictory RequiredOps fails closed.
	if r, err := ValidateHEProviderReadiness("", HECustodyRequirement{
		Mode:        BallotPrivacyPublic,
		RequiredOps: HESecretOpPaillierKeyGen,
	}); !errors.Is(err, ErrAccordSpec) || r.BlockerCode != HEBlockerUnsupportedPrivacyMode {
		t.Fatalf("public+RequiredOps got (%+v, %v), want ErrAccordSpec", r, err)
	}

	// 3. Retired V2 sealed_paillier and unknown modes fail closed.
	for _, badMode := range []BallotPrivacy{BallotPrivacy("sealed_paillier"), "legacy_v2", ""} {
		r, err := ValidateHEProviderReadiness("", HECustodyRequirement{Mode: badMode, LocalCustody: true, Enforce: false})
		if !errors.Is(err, ErrAccordSpec) || r.BlockerCode != HEBlockerUnsupportedPrivacyMode {
			t.Fatalf("mode %q got (%+v, %v), want ErrAccordSpec", badMode, r, err)
		}
	}

	// 4. External threshold (LocalCustody=false, LocalVoterEncrypt=false) needs zero local provider even with Enforce=true.
	rExt, err := ValidateHEProviderReadiness("", HECustodyRequirement{
		Mode:              BallotPrivacyThresholdPaillier,
		LocalCustody:      false,
		LocalVoterEncrypt: false,
		Enforce:           true,
	})
	if err != nil || !rExt.EnforceEligible || rExt.BlockerCode != "" {
		t.Fatalf("external threshold zero-secret readiness got (%+v, %v), want eligible", rExt, err)
	}

	// 5. External threshold + LocalVoterEncrypt=true requires ONLY Encrypt|ProveBit (so provider lacking ThresholdPartialDecrypt still qualifies).
	if _, err := ValidateHEProviderReadiness(HEProviderIDReferenceMathBig, HECustodyRequirement{
		Mode:              BallotPrivacyThresholdPaillier,
		LocalCustody:      false,
		LocalVoterEncrypt: true,
		ModulusBits:       3072,
		Enforce:           true,
	}); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("reference voter-encrypt under enforce got %v, want ErrHEProviderNotReviewed", err)
	}
	rVoterOK, err := ValidateHEProviderReadiness(testCustodyHardenedUncoveredOpID, HECustodyRequirement{
		Mode:              BallotPrivacyThresholdPaillier,
		LocalCustody:      false,
		LocalVoterEncrypt: true,
		ModulusBits:       3072,
		Enforce:           true,
	})
	if err != nil || !rVoterOK.EnforceEligible || rVoterOK.BlockerCode != "" {
		t.Fatalf("voter-encrypt on hardenedUncoveredOp got (%+v, %v), want eligible", rVoterOK, err)
	}

	// 6. two_phase_sealed on reference provider: Enforce=false passes with EnforceEligible=false + blocker; Enforce=true fails closed.
	rRefOff, err := ValidateHEProviderReadiness("", HECustodyRequirement{
		Mode:         BallotPrivacyTwoPhaseSealed,
		LocalCustody: true,
		ModulusBits:  0, // defaults to 3072
		Enforce:      false,
	})
	if err != nil {
		t.Fatalf("reference off mode failed: %v", err)
	}
	if rRefOff.EnforceEligible || rRefOff.BlockerCode != HEBlockerProviderUnreviewed || !rRefOff.Identity.Equal(defID) {
		t.Fatalf("unexpected reference off readiness: %+v", rRefOff)
	}
	rRefEnf, err := ValidateHEProviderReadiness("", HECustodyRequirement{
		Mode:         BallotPrivacyTwoPhaseSealed,
		LocalCustody: true,
		ModulusBits:  3072,
		Enforce:      true,
	})
	if !errors.Is(err, ErrHEProviderNotReviewed) || !errors.Is(err, he.ErrProviderNotReviewed) {
		t.Fatalf("reference enforce got %v, want ErrHEProviderNotReviewed", err)
	}
	if rRefEnf.EnforceEligible || rRefEnf.BlockerCode != HEBlockerProviderUnreviewed {
		t.Fatalf("unexpected reference enforce readiness: %+v", rRefEnf)
	}

	// 7. Unknown provider fails closed with ErrHEProviderNotRegistered.
	if r, err := ValidateHEProviderReadiness("nexum/he/missing-provider", HECustodyRequirement{
		Mode:         BallotPrivacyTwoPhaseSealed,
		LocalCustody: true,
		ModulusBits:  3072,
		Enforce:      false,
	}); !errors.Is(err, ErrHEProviderNotRegistered) || r.BlockerCode != HEBlockerProviderNotRegistered {
		t.Fatalf("unknown provider got (%+v, %v), want ErrHEProviderNotRegistered", r, err)
	}

	// 8. Invalid modulus widths & threshold bounds fail closed.
	for _, badBits := range []int{-1, 2048, 3071, 3073, 8194} {
		if r, err := ValidateHEProviderReadiness(testCustodyHardenedOKID, HECustodyRequirement{
			Mode:         BallotPrivacyTwoPhaseSealed,
			LocalCustody: true,
			ModulusBits:  badBits,
			Enforce:      true,
		}); !errors.Is(err, ErrHEProviderWidthUnsupported) || r.BlockerCode != HEBlockerProviderWidthUnsupported {
			t.Fatalf("bits=%d got (%+v, %v), want ErrHEProviderWidthUnsupported", badBits, r, err)
		}
	}
	for _, badThresh := range [][2]int{{1, 3}, {4, 3}, {2, 65}, {0, 0}} {
		if r, err := ValidateHEProviderReadiness(testCustodyHardenedOKID, HECustodyRequirement{
			Mode:         BallotPrivacyThresholdPaillier,
			LocalCustody: true,
			ModulusBits:  3072,
			Threshold:    badThresh[0],
			Total:        badThresh[1],
			Enforce:      true,
		}); !errors.Is(err, ErrHEProviderWidthUnsupported) || r.BlockerCode != HEBlockerProviderWidthUnsupported {
			t.Fatalf("t=%d,n=%d got (%+v, %v), want ErrHEProviderWidthUnsupported", badThresh[0], badThresh[1], r, err)
		}
	}

	// 9. Adversarial hardened review attestations fail closed with exact blocker codes.
	cases := []struct {
		name        string
		providerID  string
		req         HECustodyRequirement
		wantErr     error
		wantBlocker string
	}{
		{
			name:       "hardened_ok_threshold",
			providerID: testCustodyHardenedOKID,
			req: HECustodyRequirement{
				Mode: BallotPrivacyThresholdPaillier, LocalCustody: true, LocalVoterEncrypt: true,
				ModulusBits: 4096, Threshold: 3, Total: 5, Enforce: true,
			},
			wantErr:     nil,
			wantBlocker: "",
		},
		{
			name:       "bad_revision",
			providerID: testCustodyHardenedBadRevID,
			req: HECustodyRequirement{
				Mode: BallotPrivacyTwoPhaseSealed, LocalCustody: true, ModulusBits: 3072, Enforce: true,
			},
			wantErr:     ErrHEProviderRevisionMismatch,
			wantBlocker: HEBlockerProviderRevisionMismatch,
		},
		{
			name:       "wrong_platform",
			providerID: testCustodyHardenedWrongPlatID,
			req: HECustodyRequirement{
				Mode: BallotPrivacyTwoPhaseSealed, LocalCustody: true, ModulusBits: 3072, Enforce: true,
			},
			wantErr:     ErrHEProviderPlatformUnsupported,
			wantBlocker: HEBlockerProviderPlatformUnsupp,
		},
		{
			name:       "uncovered_threshold_op",
			providerID: testCustodyHardenedUncoveredOpID,
			req: HECustodyRequirement{
				Mode: BallotPrivacyThresholdPaillier, LocalCustody: true, ModulusBits: 3072, Threshold: 2, Total: 3, Enforce: true,
			},
			wantErr:     ErrHEProviderOpUncovered,
			wantBlocker: HEBlockerProviderOpUncovered,
		},
		{
			name:       "narrow_modulus_width",
			providerID: testCustodyHardenedNarrowWidthID,
			req: HECustodyRequirement{
				Mode: BallotPrivacyTwoPhaseSealed, LocalCustody: true, ModulusBits: 6144, Enforce: true,
			},
			wantErr:     ErrHEProviderWidthUnsupported,
			wantBlocker: HEBlockerProviderWidthUnsupported,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ValidateHEProviderReadiness(tc.providerID, tc.req)
			if tc.wantErr == nil {
				if err != nil || !r.EnforceEligible || r.BlockerCode != "" {
					t.Fatalf("got (%+v, %v), want eligible nil error", r, err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) || r.EnforceEligible || r.BlockerCode != tc.wantBlocker {
				t.Fatalf("got (%+v, %v), want err=%v blocker=%q", r, err, tc.wantErr, tc.wantBlocker)
			}
		})
	}
}

func TestCustodyThresholdDealerSharePublicKeyAndAccordLifecycle(t *testing.T) {
	hardenedProv := registerCustodyTestProviders(t)

	a1, a2, a3 := newCustodyActor(t), newCustodyActor(t), newCustodyActor(t)
	authPubs := []Public{a1.pub, a2.pub, a3.pub}

	// Pre-keygen gate checks fail fast before generating safe primes.
	if _, err := BeginUnboundThresholdDealerSetup("", 3072, 2, 3, true); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("unbound enforce on reference got %v, want ErrHEProviderNotReviewed", err)
	}
	if _, err := BeginThresholdDealerSetup("", 3072, 2, authPubs, true); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("bound enforce on reference got %v, want ErrHEProviderNotReviewed", err)
	}
	if _, err := BeginThresholdDealerSetup("", 3073, 2, authPubs, false); !errors.Is(err, ErrHEProviderWidthUnsupported) {
		t.Fatalf("odd modulus got %v, want ErrHEProviderWidthUnsupported", err)
	}
	if _, err := BeginThresholdDealerSetup("", 3072, 2, []Public{a1.pub, a1.pub, a2.pub}, false); !errors.Is(err, ErrAccordSpec) {
		t.Fatalf("duplicate authority pub got %v, want ErrAccordSpec", err)
	}

	// 1. Unbound -> BindAuthorities -> Detach 2 of 3 -> Abort remaining 1 (interruption before full detach).
	dealer, err := BeginUnboundThresholdDealerSetup(HEProviderIDReferenceMathBig, 3072, 2, 3, false)
	if err != nil {
		t.Fatalf("BeginUnboundThresholdDealerSetup: %v", err)
	}
	var disposeCount atomic.Int32
	var lastDispose HEDealerDisposalEvent
	var disposeMu sync.Mutex
	dealer.SetDisposalHook(func(ev HEDealerDisposalEvent) {
		disposeMu.Lock()
		lastDispose = ev
		disposeMu.Unlock()
		disposeCount.Add(1)
	})

	if !dealer.ProviderIdentity().Equal(DefaultHEProviderIdentity()) {
		t.Fatalf("dealer identity mismatch: %+v", dealer.ProviderIdentity())
	}
	if dealer.IsBound() || dealer.IsExposed() || dealer.IsAborted() || dealer.Remaining() != 3 {
		t.Fatalf("unexpected fresh unbound dealer state: bound=%v exposed=%v aborted=%v rem=%d",
			dealer.IsBound(), dealer.IsExposed(), dealer.IsAborted(), dealer.Remaining())
	}
	if _, err := dealer.Authorities(); !errors.Is(err, ErrHEDealerUnbound) {
		t.Fatalf("unbound Authorities() got %v, want ErrHEDealerUnbound", err)
	}
	if _, err := dealer.DetachShare(a1.pub.ID()); !errors.Is(err, ErrHEDealerUnbound) {
		t.Fatalf("unbound DetachShare got %v, want ErrHEDealerUnbound", err)
	}
	// Wrong authority count leaves dealer unbound and unmutated.
	if err := dealer.BindAuthorities([]Public{a1.pub, a2.pub}); !errors.Is(err, ErrAccordSpec) {
		t.Fatalf("wrong count BindAuthorities got %v, want ErrAccordSpec", err)
	}
	if dealer.IsBound() {
		t.Fatalf("failed BindAuthorities mutated bound state")
	}

	if err := dealer.BindAuthorities(authPubs); err != nil {
		t.Fatalf("BindAuthorities: %v", err)
	}
	if !dealer.IsBound() || !dealer.IsExposed() {
		t.Fatalf("expected dealer bound+exposed after BindAuthorities")
	}
	if err := dealer.BindAuthorities(authPubs); !errors.Is(err, ErrHEDealerAlreadyBound) {
		t.Fatalf("second BindAuthorities got %v, want ErrHEDealerAlreadyBound", err)
	}

	pkHandle := dealer.PublicKey()
	if pkHandle == nil || pkHandle.Bits() != 3072 || pkHandle.Threshold() != 2 || pkHandle.Total() != 3 {
		t.Fatalf("unexpected ThresholdPublicKeyHandle: %+v", pkHandle)
	}
	// Mutating returned NBytes slice must not affect handle.
	nCopy := pkHandle.NBytes()
	nCopy[0] ^= 0xff
	if bytes.Equal(nCopy, pkHandle.NBytes()) {
		t.Fatalf("NBytes returned aliased backing slice")
	}

	// ThresholdPublicKeyHandle strict JSON round-trip and adversarial refusals.
	pkJSON, err := json.Marshal(pkHandle)
	if err != nil {
		t.Fatalf("Marshal ThresholdPublicKeyHandle: %v", err)
	}
	pkParsed, err := ParseThresholdPublicKeyJSON(pkJSON)
	if err != nil {
		t.Fatalf("ParseThresholdPublicKeyJSON: %v", err)
	}
	var pkUnmarshaled ThresholdPublicKeyHandle
	if err := json.Unmarshal(pkJSON, &pkUnmarshaled); err != nil {
		t.Fatalf("json.Unmarshal ThresholdPublicKeyHandle: %v", err)
	}
	if !pkParsed.Equal(pkHandle) || !pkParsed.Clone().Equal(pkHandle) || !pkUnmarshaled.Equal(pkHandle) {
		t.Fatalf("parsed/cloned/unmarshaled ThresholdPublicKeyHandle mismatch")
	}
	if _, err := ParseThresholdPublicKeyJSON(append(slicesClone(pkJSON), ' ', '{')); !errors.Is(err, ErrWireTrailingData) {
		t.Fatalf("trailing data got %v, want ErrWireTrailingData", err)
	}
	if _, err := ParseThresholdPublicKeyJSON([]byte(`{"n":"AA==","n":"AA==","v":"AA==","threshold":2,"total":3,"verification_keys":[],"commitments":[]}`)); !errors.Is(err, ErrWireDuplicateKey) {
		t.Fatalf("duplicate key got %v, want ErrWireDuplicateKey", err)
	}
	if _, err := ParseThresholdPublicKeyJSON([]byte(`{"unknown_field":1}`)); !errors.Is(err, ErrWireUnknownField) {
		t.Fatalf("unknown field got %v, want ErrWireUnknownField", err)
	}
	if _, err := ParseThresholdPublicKeyJSON([]byte(`null`)); !errors.Is(err, ErrWireNullValue) {
		t.Fatalf("null json got %v, want ErrWireNullValue", err)
	}
	// Tampered Feldman commitment must fail validation.
	tamperedPK := pkParsed.pk.Clone()
	tamperedPK.VerificationKeys[0][len(tamperedPK.VerificationKeys[0])-1] ^= 0x01
	tamperedJSON, _ := json.Marshal(tamperedPK)
	if _, err := ParseThresholdPublicKeyJSON(tamperedJSON); !errors.Is(err, ErrTwoPhaseSpec) {
		t.Fatalf("tampered Feldman verification key got %v, want ErrTwoPhaseSpec", err)
	}

	roster, err := dealer.Authorities()
	if err != nil || len(roster) != 3 {
		t.Fatalf("Authorities() got (%d, %v), want 3", len(roster), err)
	}

	// Detach 2 shares, check unknown/duplicate detach, then Abort the 3rd share deterministically.
	if _, err := dealer.DetachShare("unknown-actor"); !errors.Is(err, ErrTwoPhaseAuthority) {
		t.Fatalf("unknown DetachShare got %v, want ErrTwoPhaseAuthority", err)
	}
	sh1, err := dealer.DetachShare(a1.pub.ID())
	if err != nil {
		t.Fatalf("DetachShare(a1): %v", err)
	}
	defer sh1.Wipe()
	// Verify live non-nil dealer & share handles redact and refuse JSON/Text marshaling.
	if got := fmt.Sprintf("%v|%v", dealer, sh1); !strings.Contains(got, "he-threshold-dealer:redacted") || !strings.Contains(got, "he-threshold-share:redacted") {
		t.Fatalf("live handle redaction failed: %q", got)
	}
	if _, err := json.Marshal(dealer); err == nil {
		t.Fatalf("expected json.Marshal on live dealer to fail")
	}
	if _, err := json.Marshal(sh1); err == nil {
		t.Fatalf("expected json.Marshal on live share to fail")
	}
	if _, err := dealer.DetachShare(a1.pub.ID()); !errors.Is(err, ErrHEKeyWiped) {
		t.Fatalf("double DetachShare(a1) got %v, want ErrHEKeyWiped", err)
	}
	sh2, err := dealer.DetachShare(a2.pub.ID())
	if err != nil {
		t.Fatalf("DetachShare(a2): %v", err)
	}
	defer sh2.Wipe()
	if dealer.Remaining() != 1 || disposeCount.Load() != 0 {
		t.Fatalf("expected remaining=1 disposeCount=0, got rem=%d disp=%d", dealer.Remaining(), disposeCount.Load())
	}

	// Abort wipes remaining undetached share 3 deterministically and fires hook once.
	dealer.Abort()
	dealer.Abort()
	if disposeCount.Load() != 1 {
		t.Fatalf("expected disposal hook to fire once on Abort, got %d", disposeCount.Load())
	}
	disposeMu.Lock()
	ev := lastDispose
	disposeMu.Unlock()
	if ev.Reason != "aborted" || ev.DetachedShares != 2 || ev.WipedShares != 1 || dealer.Remaining() != 0 || !dealer.IsAborted() {
		t.Fatalf("unexpected abort disposal event: %+v (rem=%d aborted=%v)", ev, dealer.Remaining(), dealer.IsAborted())
	}
	if dealer.PublicKey() != nil {
		t.Fatalf("expected aborted dealer PublicKey() == nil")
	}
	if _, err := dealer.Authorities(); !errors.Is(err, ErrHEKeyWiped) {
		t.Fatalf("aborted dealer Authorities() got %v, want ErrHEKeyWiped", err)
	}
	if _, err := dealer.DetachShare(a3.pub.ID()); !errors.Is(err, ErrHEKeyWiped) {
		t.Fatalf("aborted dealer DetachShare(a3) got %v, want ErrHEKeyWiped", err)
	}

	// Build a V3 threshold TwoPhaseSealedAccord using ONLY opaque custody handles!
	proposer, freezer, voter1, voter2 := newCustodyActor(t), newCustodyActor(t), newCustodyActor(t), newCustodyActor(t)
	spec := TwoPhaseSealedAccordSpec{
		AccordID:            "accord-custody-threshold-1",
		Nonce:               "nonce-th-1",
		Purpose:             "Threshold custody lifecycle test",
		Scope:               "release/v3",
		Participants:        []Public{proposer.pub, freezer.pub, voter1.pub, voter2.pub, a1.pub, a2.pub, a3.pub},
		AuthorizedProposers: []string{proposer.pub.ID()},
		FreezeAuthority:     freezer.pub.ID(),
		TallyAuthority:      a1.pub.ID(),
		Voters: []TwoPhaseVoter{
			{Actor: voter1.pub.ID(), Weight: 2, DomainRoles: []string{"security"}},
			{Actor: voter2.pub.ID(), Weight: 3, DomainRoles: []string{"sre"}},
		},
		MinProposals: 2,
		MaxOptions:   4,
		BallotMode:   BallotSingleChoice,
		TieBreak:     TieBreakDeadlock,
	}
	// ApplyToSpec rejects mismatched roster first.
	if err := pkHandle.ApplyToSpec(&spec, roster[:2]); err == nil {
		t.Fatalf("expected ApplyToSpec with short roster to fail")
	}
	if err := pkHandle.ApplyToSpec(&spec, roster); err != nil {
		t.Fatalf("ApplyToSpec: %v", err)
	}
	fromSpec, err := ThresholdPublicKeyFromSpec(spec)
	if err != nil || !fromSpec.Equal(pkHandle) {
		t.Fatalf("ThresholdPublicKeyFromSpec got (%v, %v), want equal", fromSpec, err)
	}
	badSpec := spec
	badSpec.PaillierPublicKey = append([]byte{0x01}, badSpec.PaillierPublicKey[1:]...)
	if _, err := ThresholdPublicKeyFromSpec(badSpec); !errors.Is(err, ErrTwoPhaseSpec) {
		t.Fatalf("mismatched PaillierPublicKey got %v, want ErrTwoPhaseSpec", err)
	}

	accord, err := NewTwoPhaseSealedAccord(spec)
	if err != nil {
		t.Fatalf("NewTwoPhaseSealedAccord: %v", err)
	}
	if _, err := accord.ProposeOption(proposer.id, newCustodyOption("opt-a", "Option A", 1), 100); err != nil {
		t.Fatalf("ProposeOption opt-a: %v", err)
	}
	if _, err := accord.ProposeOption(proposer.id, newCustodyOption("opt-b", "Option B", 2), 101); err != nil {
		t.Fatalf("ProposeOption opt-b: %v", err)
	}
	freeze, err := accord.FreezeProposals(freezer.id, 110)
	if err != nil {
		t.Fatalf("FreezeProposals: %v", err)
	}

	// Encrypt voter 1 ballot via reference provider: enforce=true fails closed, enforce=false passes.
	if _, err := EncryptTwoPhaseSealedBallotWithProvider(HEProviderIDReferenceMathBig, true, spec, freeze, voter1.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("r1"), 120); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("EncryptTwoPhaseSealedBallotWithProvider enforce on ref got %v, want ErrHEProviderNotReviewed", err)
	}
	b1, err := EncryptTwoPhaseSealedBallotWithProvider(HEProviderIDReferenceMathBig, false, spec, freeze, voter1.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("r1"), 120)
	if err != nil {
		t.Fatalf("EncryptTwoPhaseSealedBallotWithProvider(ref): %v", err)
	}
	// Encrypt voter 2 ballot via reviewed hardened provider under enforce=true!
	prevEnc := hardenedProv.encryptCalls.Load()
	b2, err := EncryptTwoPhaseSealedBallotWithProvider(testCustodyHardenedOKID, true, spec, freeze, voter2.id, map[string]BallotPosition{"opt-a": BallotApprove, "opt-b": BallotDissent}, Hash("r2"), 121)
	if err != nil {
		t.Fatalf("EncryptTwoPhaseSealedBallotWithProvider(hardenedOK, enforce=true): %v", err)
	}
	if hardenedProv.encryptCalls.Load() != prevEnc+1 {
		t.Fatalf("expected EncryptAndProveBallot delegation to hardened provider")
	}
	if err := accord.CastSealedBallot(b1); err != nil {
		t.Fatalf("CastSealedBallot(b1): %v", err)
	}
	if err := accord.CastSealedBallot(b2); err != nil {
		t.Fatalf("CastSealedBallot(b2): %v", err)
	}

	snap, err := PrepareTwoPhaseThresholdSnapshotFromAccord(accord)
	if err != nil {
		t.Fatalf("PrepareTwoPhaseThresholdSnapshotFromAccord: %v", err)
	}

	// Wrong authority identity on sh1 must fail closed.
	if _, err := sh1.ComputePartial(roster, snap, a2.id, 130); !errors.Is(err, ErrTwoPhaseAuthority) {
		t.Fatalf("wrong auth identity on sh1 got %v, want ErrTwoPhaseAuthority", err)
	}
	if sh1.Index() != 1 || sh1.Actor() != a1.pub.ID() || sh1.IsWiped() {
		t.Fatalf("unexpected sh1 metadata: idx=%d actor=%s wiped=%v", sh1.Index(), sh1.Actor(), sh1.IsWiped())
	}

	p1, err := sh1.ComputePartial(roster, snap, a1.id, 130)
	if err != nil {
		t.Fatalf("sh1.ComputePartial: %v", err)
	}
	p2, err := sh2.ComputePartial(roster, snap, a2.id, 131)
	if err != nil {
		t.Fatalf("sh2.ComputePartial: %v", err)
	}

	if err := VerifyTwoPhaseThresholdPartialFromAccord(accord, snap, p1); err != nil {
		t.Fatalf("VerifyTwoPhaseThresholdPartialFromAccord(p1): %v", err)
	}
	if err := VerifyTwoPhaseThresholdPartialWithHandle(pkHandle, roster, snap, p2); err != nil {
		t.Fatalf("VerifyTwoPhaseThresholdPartialWithHandle(p2): %v", err)
	}

	if err := VerifyTwoPhaseThresholdPartialWithHandle(nil, roster, snap, p2); !errors.Is(err, ErrTwoPhaseSpec) {
		t.Fatalf("nil handle VerifyTwoPhaseThresholdPartialWithHandle got %v, want ErrTwoPhaseSpec", err)
	}
	if _, err := FinalizeTwoPhaseThresholdTallyWithHandle(accord, nil, roster, []TwoPhaseThresholdPartialDecryption{p1, p2}, 131); !errors.Is(err, ErrTwoPhaseSpec) {
		t.Fatalf("nil handle FinalizeTwoPhaseThresholdTallyWithHandle got %v, want ErrTwoPhaseSpec", err)
	}
	// Single-authority TallyTwoPhaseSealedAccordWithProvider must fail closed on threshold Accord.
	dummyKey, err := NewSealedTallyKeyWithProvider(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("dummyKey: %v", err)
	}
	defer dummyKey.Wipe()
	if _, err := TallyTwoPhaseSealedAccordWithProvider(accord, HEProviderIDReferenceMathBig, false, a1.id, dummyKey, 131); !errors.Is(err, ErrTwoPhaseAuthority) {
		t.Fatalf("single-authority tally on threshold accord got %v, want ErrTwoPhaseAuthority", err)
	}

	thBundle, err := FinalizeTwoPhaseThresholdTallyWithHandle(accord, pkHandle, roster, []TwoPhaseThresholdPartialDecryption{p1, p2}, 131)
	if err != nil {
		t.Fatalf("FinalizeTwoPhaseThresholdTallyWithHandle: %v", err)
	}
	if _, err := FinalizeTwoPhaseThresholdTallyFromAccord(nil, nil, 131); !errors.Is(err, ErrTwoPhaseSpec) {
		t.Fatalf("nil FinalizeTwoPhaseThresholdTallyFromAccord got %v, want ErrTwoPhaseSpec", err)
	}
	if _, err := FinalizeTwoPhaseThresholdTallyFromAccord(accord, []TwoPhaseThresholdPartialDecryption{p1, p2}, 131); !errors.Is(err, ErrTwoPhasePhase) {
		t.Fatalf("already-tallied FinalizeTwoPhaseThresholdTallyFromAccord got %v, want ErrTwoPhasePhase", err)
	}
	if thBundle.ThresholdTally.WinningOptionID != "opt-a" {
		t.Fatalf("winning option = %q, want opt-a", thBundle.ThresholdTally.WinningOptionID)
	}
	if err := VerifyTwoPhaseThresholdAccordWithContext(thBundle, TrustedSoDContextV3{}); err != nil {
		t.Fatalf("VerifyTwoPhaseThresholdAccordWithContext: %v", err)
	}
	fromRes, err := ThresholdPublicKeyFromTallyResult(thBundle.ThresholdTally)
	if err != nil || !fromRes.Equal(pkHandle) {
		t.Fatalf("ThresholdPublicKeyFromTallyResult got (%v, %v), want equal", fromRes, err)
	}

	// Concurrency-safe revoke + drain + wipe race test on ThresholdShareHandle.
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for g := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for iter := range 3 {
				part, cErr := sh1.ComputePartial(roster, snap, a1.id, int64(200+idx*10+iter))
				if cErr == nil {
					if vErr := VerifyTwoPhaseThresholdPartialWithHandle(pkHandle, roster, snap, part); vErr != nil {
						errCh <- fmt.Errorf("verified partial invalid during concurrent wipe: %w", vErr)
						return
					}
				} else if !errors.Is(cErr, ErrHEKeyWiped) {
					errCh <- fmt.Errorf("unexpected error during concurrent wipe: %w", cErr)
					return
				}
			}
		}(g)
	}
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sh1.Wipe()
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
	if !sh1.IsWiped() {
		t.Fatalf("expected sh1.IsWiped() == true after concurrent Wipe()")
	}
	if _, err := sh1.ComputePartial(roster, snap, a1.id, 300); !errors.Is(err, ErrHEKeyWiped) {
		t.Fatalf("post-wipe ComputePartial got %v, want ErrHEKeyWiped", err)
	}
}

func TestCustodyThresholdDealerFullDetachAndAntiRelabeling(t *testing.T) {
	registerCustodyTestProviders(t)

	a1, a2, a3 := newCustodyActor(t), newCustodyActor(t), newCustodyActor(t)
	authPubs := []Public{a1.pub, a2.pub, a3.pub}

	// 1. Complete detachment fires disposal hook once with Reason="completed", WipedShares=0.
	dealer, err := BeginThresholdDealerSetup(HEProviderIDReferenceMathBig, 3072, 2, authPubs, false)
	if err != nil {
		t.Fatalf("BeginThresholdDealerSetup: %v", err)
	}
	var events []HEDealerDisposalEvent
	var evMu sync.Mutex
	dealer.SetDisposalHook(func(ev HEDealerDisposalEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	})
	for _, pub := range authPubs {
		sh, err := dealer.DetachShare(pub.ID())
		if err != nil {
			t.Fatalf("DetachShare(%s): %v", pub.ID(), err)
		}
		sh.Wipe()
	}
	// Deferred Abort after full detachment is an idempotent no-op; Authorities() remains readable.
	dealer.Abort()
	evMu.Lock()
	if len(events) != 1 || events[0].Reason != "completed" || events[0].DetachedShares != 3 || events[0].WipedShares != 0 {
		t.Fatalf("unexpected completion disposal events: %+v", events)
	}
	evMu.Unlock()
	if roster, err := dealer.Authorities(); err != nil || len(roster) != 3 {
		t.Fatalf("Authorities() after completed defer Abort got (%d, %v), want 3", len(roster), err)
	}

	// 2. Anti-relabeling: a hardened provider wrapper attempting to return a mathbig-ref
	// key MUST be rejected and wiped immediately by NewSealedTallyKeyWithProvider and DetachShare.
	if _, err := NewSealedTallyKeyWithProvider(testCustodyHardenedOKID, 3072, true); !errors.Is(err, ErrHEProviderMismatch) {
		t.Fatalf("relabelled Paillier key under hardened provider got %v, want ErrHEProviderMismatch", err)
	}
	forgedDealer, err := BeginThresholdDealerSetup(testCustodyHardenedOKID, 3072, 2, authPubs, true)
	if err != nil {
		t.Fatalf("BeginThresholdDealerSetup(forged wrapper): %v", err)
	}
	defer forgedDealer.Abort()
	if _, err := forgedDealer.DetachShare(a1.pub.ID()); !errors.Is(err, ErrHEProviderMismatch) {
		t.Fatalf("relabelled threshold share DetachShare got %v, want ErrHEProviderMismatch", err)
	}
	if !forgedDealer.IsAborted() || forgedDealer.Remaining() != 0 {
		t.Fatalf("expected forgedDealer aborted and wiped after mismatch, aborted=%v rem=%d", forgedDealer.IsAborted(), forgedDealer.Remaining())
	}
}

func TestCustodySealedTallyKeyProviderAndTallyLifecycle(t *testing.T) {
	registerCustodyTestProviders(t)

	// Enforce=true on reference provider fails closed before keygen.
	if _, err := NewSealedTallyKeyWithProvider("", 3072, true); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("NewSealedTallyKeyWithProvider enforce on ref got %v, want ErrHEProviderNotReviewed", err)
	}
	if _, err := NewSealedTallyKeyWithProvider("", 3073, false); !errors.Is(err, ErrHEProviderWidthUnsupported) {
		t.Fatalf("NewSealedTallyKeyWithProvider odd bits got %v, want ErrHEProviderWidthUnsupported", err)
	}

	key, err := NewSealedTallyKeyWithProvider(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("NewSealedTallyKeyWithProvider: %v", err)
	}
	defer key.Wipe()
	if !key.ProviderIdentity().Equal(DefaultHEProviderIdentity()) || key.Bits() != 3072 || key.IsExposed() || key.IsWiped() {
		t.Fatalf("unexpected fresh key state: id=%+v bits=%d exp=%v wiped=%v",
			key.ProviderIdentity(), key.Bits(), key.IsExposed(), key.IsWiped())
	}

	pubBytes := key.PublicKeyExposed()
	if len(pubBytes) == 0 || !key.IsExposed() {
		t.Fatalf("PublicKeyExposed did not mark key exposed")
	}

	proposer, freezer, tallyAuth, voter1, voter2 := newCustodyActor(t), newCustodyActor(t), newCustodyActor(t), newCustodyActor(t), newCustodyActor(t)
	spec := TwoPhaseSealedAccordSpec{
		AccordID:            "accord-custody-sealed-1",
		Nonce:               "nonce-s1",
		Purpose:             "Single-authority provider-gated sealed accord",
		Scope:               "release/v3",
		Participants:        []Public{proposer.pub, freezer.pub, tallyAuth.pub, voter1.pub, voter2.pub},
		AuthorizedProposers: []string{proposer.pub.ID()},
		FreezeAuthority:     freezer.pub.ID(),
		TallyAuthority:      tallyAuth.pub.ID(),
		PaillierPublicKey:   pubBytes,
		Voters: []TwoPhaseVoter{
			{Actor: voter1.pub.ID(), Weight: 2},
			{Actor: voter2.pub.ID(), Weight: 3},
		},
		MinProposals: 2,
		MaxOptions:   4,
		BallotMode:   BallotApproval,
		TieBreak:     TieBreakDeadlock,
	}
	accord, err := NewTwoPhaseSealedAccord(spec)
	if err != nil {
		t.Fatalf("NewTwoPhaseSealedAccord: %v", err)
	}
	if _, err := accord.ProposeOption(proposer.id, newCustodyOption("opt-x", "Option X", 1), 100); err != nil {
		t.Fatalf("ProposeOption opt-x: %v", err)
	}
	if _, err := accord.ProposeOption(proposer.id, newCustodyOption("opt-y", "Option Y", 2), 101); err != nil {
		t.Fatalf("ProposeOption opt-y: %v", err)
	}
	freeze, err := accord.FreezeProposals(freezer.id, 110)
	if err != nil {
		t.Fatalf("FreezeProposals: %v", err)
	}

	b1, err := EncryptTwoPhaseSealedBallotWithProvider(HEProviderIDReferenceMathBig, false, spec, freeze, voter1.id, map[string]BallotPosition{"opt-x": BallotApprove, "opt-y": BallotDissent}, Hash("rs1"), 120)
	if err != nil {
		t.Fatalf("Encrypt b1: %v", err)
	}
	b2, err := EncryptTwoPhaseSealedBallotWithProvider(testCustodyHardenedOKID, true, spec, freeze, voter2.id, map[string]BallotPosition{"opt-x": BallotApprove}, Hash("rs2"), 121)
	if err != nil {
		t.Fatalf("Encrypt b2: %v", err)
	}
	if err := accord.CastSealedBallot(b1); err != nil {
		t.Fatalf("Cast b1: %v", err)
	}
	if err := accord.CastSealedBallot(b2); err != nil {
		t.Fatalf("Cast b2: %v", err)
	}

	// Tally gate refusals:
	// 1. Enforce=true on reference fails closed.
	if _, err := TallyTwoPhaseSealedAccordWithProvider(accord, HEProviderIDReferenceMathBig, true, tallyAuth.id, key, 130); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("Tally enforce on ref got %v, want ErrHEProviderNotReviewed", err)
	}
	// 2. Cross-provider mismatch fails closed (reference key under hardenedOK provider).
	if _, err := TallyTwoPhaseSealedAccordWithProvider(accord, testCustodyHardenedOKID, true, tallyAuth.id, key, 130); !errors.Is(err, ErrHEProviderMismatch) {
		t.Fatalf("Tally cross-provider mismatch got %v, want ErrHEProviderMismatch", err)
	}
	// 3. Unrelated wrong key rejected WITHOUT mutating its IsExposed() flag.
	otherKey, err := NewSealedTallyKeyWithProvider(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("otherKey: %v", err)
	}
	defer otherKey.Wipe()
	if _, err := TallyTwoPhaseSealedAccordWithProvider(accord, HEProviderIDReferenceMathBig, false, tallyAuth.id, otherKey, 130); !errors.Is(err, ErrTwoPhaseAuthority) {
		t.Fatalf("Tally with wrong key got %v, want ErrTwoPhaseAuthority", err)
	}
	if otherKey.IsExposed() {
		t.Fatalf("rejected wrong tallyKey must not be marked exposed")
	}

	// 4. Valid tally succeeds and verifies offline.
	res, err := TallyTwoPhaseSealedAccordWithProvider(accord, HEProviderIDReferenceMathBig, false, tallyAuth.id, key, 130)
	if err != nil {
		t.Fatalf("TallyTwoPhaseSealedAccordWithProvider: %v", err)
	}
	if res.WinningOptionID != "opt-x" {
		t.Fatalf("WinningOptionID = %q, want opt-x", res.WinningOptionID)
	}
	if err := VerifyTwoPhaseSealedAccordWithContext(accord.Bundle(), TrustedSoDContextV3{}); err != nil {
		t.Fatalf("VerifyTwoPhaseSealedAccordWithContext: %v", err)
	}

	// 5. Wiped key fails closed cleanly.
	key.Wipe()
	if !key.IsWiped() || key.PublicKeyExposed() != nil {
		t.Fatalf("expected wiped key state")
	}
	if _, err := TallyTwoPhaseSealedAccordWithProvider(accord, HEProviderIDReferenceMathBig, false, tallyAuth.id, key, 131); !errors.Is(err, ErrHEKeyWiped) {
		t.Fatalf("Tally with wiped key got %v, want ErrHEKeyWiped", err)
	}
}

func TestCustodyKeyPoolsIsolationExposureOverflowReconfigAndClose(t *testing.T) {
	registerCustodyTestProviders(t)
	defID := DefaultHEProviderIdentity()

	// --- SealedTallyKeyPool ---
	pPool := NewSealedTallyKeyPool(1, 2)
	defer pPool.Close()

	// Enforcement gate blocks Warm/Acquire on reference when enforce=true.
	if err := pPool.Warm(HEProviderIDReferenceMathBig, 3072, 1, true); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("SealedTallyKeyPool.Warm enforce on ref got %v, want ErrHEProviderNotReviewed", err)
	}
	if _, err := pPool.Acquire(HEProviderIDReferenceMathBig, 3072, true); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("SealedTallyKeyPool.Acquire enforce on ref got %v, want ErrHEProviderNotReviewed", err)
	}

	if err := pPool.Warm(HEProviderIDReferenceMathBig, 3072, 1, false); err != nil {
		t.Fatalf("SealedTallyKeyPool.Warm: %v", err)
	}
	if pPool.AvailableFor(defID, 3072) != 1 || pPool.AvailableFor(defID, 3074) != 0 {
		t.Fatalf("bucket isolation mismatch: 3072=%d 3074=%d", pPool.AvailableFor(defID, 3072), pPool.AvailableFor(defID, 3074))
	}

	k1, err := pPool.Acquire(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("Acquire k1: %v", err)
	}
	if err := pPool.Release(HEProviderIDReferenceMathBig, k1); err != nil {
		t.Fatalf("Release k1: %v", err)
	}
	// Ownership handoff invariant: old handle k1 is invalidated before pooled key is visible.
	if !k1.IsWiped() {
		t.Fatalf("expected released handle k1 to relinquish ownership")
	}
	k1.Wipe() // Must NOT affect the pooled key!
	if err := pPool.Release(HEProviderIDReferenceMathBig, k1); !errors.Is(err, ErrHEKeyWiped) {
		t.Fatalf("double Release(k1) got %v, want ErrHEKeyWiped", err)
	}

	k2, err := pPool.Acquire(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("Acquire k2: %v", err)
	}
	if k2.IsWiped() || k2.IsExposed() {
		t.Fatalf("pooled key corrupted by old handle Wipe()")
	}

	// Exposed key rejected and wiped.
	k2.MarkExposed()
	if err := pPool.Release(HEProviderIDReferenceMathBig, k2); !errors.Is(err, ErrHEKeyExposed) {
		t.Fatalf("Release exposed key got %v, want ErrHEKeyExposed", err)
	}
	if !k2.IsWiped() || !k2.IsExposed() {
		t.Fatalf("expected exposed key to be wiped on rejected Release")
	}

	// Provider mismatch rejected and wiped.
	kMis, err := NewSealedTallyKeyWithProvider(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("NewSealedTallyKeyWithProvider: %v", err)
	}
	if err := pPool.Release(testCustodyHardenedOKID, kMis); !errors.Is(err, ErrHEProviderMismatch) {
		t.Fatalf("Release provider mismatch got %v, want ErrHEProviderMismatch", err)
	}
	if !kMis.IsWiped() {
		t.Fatalf("expected provider-mismatched key wiped on Release")
	}

	// Overflow + Reconfigure + Close synchronous wiping.
	kA, err := pPool.Acquire(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("Acquire kA: %v", err)
	}
	kB, err := pPool.Acquire(HEProviderIDReferenceMathBig, 3072, false)
	if err != nil {
		t.Fatalf("Acquire kB: %v", err)
	}
	if err := pPool.Release(HEProviderIDReferenceMathBig, kA); err != nil {
		t.Fatalf("Release kA: %v", err)
	}
	if err := pPool.Release(HEProviderIDReferenceMathBig, kB); err != nil {
		t.Fatalf("Release kB (overflow): %v", err)
	}
	pPool.Reconfigure(0, 0)
	if pPool.AvailableFor(defID, 3072) != 0 {
		t.Fatalf("expected Reconfigure(0,0) to evict all pooled keys")
	}
	pPool.Close()
	st := pPool.Stats()
	if !st.Closed || st.RejectedExposed < 1 || st.RejectedMismatch < 1 || st.WipedOnOverflow < 1 || st.WipedOnReconfig < 1 {
		t.Fatalf("unexpected SealedTallyKeyPool stats: %+v", st)
	}
	if _, err := pPool.Acquire(HEProviderIDReferenceMathBig, 3072, false); !errors.Is(err, ErrHEPoolClosed) {
		t.Fatalf("Acquire after Close got %v, want ErrHEPoolClosed", err)
	}

	// --- ThresholdDealerPool ---
	dPool := NewThresholdDealerPool(1, 2)
	defer dPool.Close()

	if err := dPool.Warm(HEProviderIDReferenceMathBig, 3072, 2, 3, 1, true); !errors.Is(err, ErrHEProviderNotReviewed) {
		t.Fatalf("ThresholdDealerPool.Warm enforce on ref got %v, want ErrHEProviderNotReviewed", err)
	}
	if err := dPool.Warm(HEProviderIDReferenceMathBig, 3072, 2, 3, 1, false); err != nil {
		t.Fatalf("ThresholdDealerPool.Warm: %v", err)
	}
	if dPool.AvailableFor(defID, 3072, 2, 3) != 1 || dPool.AvailableFor(defID, 3072, 2, 4) != 0 {
		t.Fatalf("threshold bucket isolation mismatch")
	}

	d1, err := dPool.Acquire(HEProviderIDReferenceMathBig, 3072, 2, 3, false)
	if err != nil {
		t.Fatalf("dPool.Acquire d1: %v", err)
	}
	if d1.IsBound() || d1.IsExposed() || d1.Remaining() != 3 {
		t.Fatalf("expected clean unbound dealer from pool")
	}
	if err := dPool.Release(HEProviderIDReferenceMathBig, d1); err != nil {
		t.Fatalf("dPool.Release d1: %v", err)
	}
	// Old handle d1 is dead and cannot abort or bind the pooled dealer.
	d1.Abort()
	a1, a2, a3 := newCustodyActor(t), newCustodyActor(t), newCustodyActor(t)
	if err := d1.BindAuthorities([]Public{a1.pub, a2.pub, a3.pub}); !errors.Is(err, ErrHEKeyWiped) {
		t.Fatalf("BindAuthorities on released handle d1 got %v, want ErrHEKeyWiped", err)
	}

	d2, err := dPool.Acquire(HEProviderIDReferenceMathBig, 3072, 2, 3, false)
	if err != nil {
		t.Fatalf("dPool.Acquire d2: %v", err)
	}
	if d2.IsAborted() || d2.Remaining() != 3 {
		t.Fatalf("pooled dealer corrupted by old handle Abort()")
	}
	var d2Disposed atomic.Bool
	d2.SetDisposalHook(func(ev HEDealerDisposalEvent) {
		if ev.WipedShares == 3 {
			d2Disposed.Store(true)
		}
	})
	// Binding d2 marks it exposed; Release MUST reject and synchronously wipe all 3 shares!
	if err := d2.BindAuthorities([]Public{a1.pub, a2.pub, a3.pub}); err != nil {
		t.Fatalf("d2.BindAuthorities: %v", err)
	}
	if err := dPool.Release(HEProviderIDReferenceMathBig, d2); !errors.Is(err, ErrHEKeyExposed) {
		t.Fatalf("Release bound dealer got %v, want ErrHEKeyExposed", err)
	}
	if !d2Disposed.Load() || !d2.IsAborted() || d2.Remaining() != 0 {
		t.Fatalf("bound dealer was not synchronously wiped on rejected Release")
	}

	// Provider mismatch rejection + populated-bucket Close synchronous wipe on ThresholdDealerPool.
	dMis, err := BeginUnboundThresholdDealerSetup(HEProviderIDReferenceMathBig, 3072, 2, 3, false)
	if err != nil {
		t.Fatalf("BeginUnboundThresholdDealerSetup(dMis): %v", err)
	}
	if err := dPool.Release(testCustodyHardenedOKID, dMis); !errors.Is(err, ErrHEProviderMismatch) {
		t.Fatalf("Release provider-mismatched dealer got %v, want ErrHEProviderMismatch", err)
	}
	if !dMis.IsAborted() || dMis.Remaining() != 0 {
		t.Fatalf("expected provider-mismatched dealer wiped on Release")
	}
	if err := dPool.Warm(HEProviderIDReferenceMathBig, 3072, 2, 3, 1, false); err != nil {
		t.Fatalf("dPool.Warm before Close: %v", err)
	}
	if dPool.AvailableFor(defID, 3072, 2, 3) != 1 {
		t.Fatalf("expected 1 pooled dealer before Close")
	}

	// Close wipes remaining pooled dealers synchronously.
	dPool.Close()
	dst := dPool.Stats()
	if !dst.Closed || dst.RejectedExposed < 1 || dst.RejectedMismatch < 1 || dst.WipedOnClose < 1 {
		t.Fatalf("unexpected ThresholdDealerPool stats: %+v", dst)
	}
	if _, err := dPool.Acquire(HEProviderIDReferenceMathBig, 3072, 2, 3, false); !errors.Is(err, ErrHEPoolClosed) {
		t.Fatalf("ThresholdDealerPool.Acquire after Close got %v, want ErrHEPoolClosed", err)
	}
}

func slicesClone[S ~[]E, E any](s S) S {
	if s == nil {
		return nil
	}
	out := make(S, len(s))
	copy(out, s)
	return out
}
