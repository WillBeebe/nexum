package nex

import (
	"errors"
	"strings"
	"testing"
)

func assertWrappedError(t *testing.T, err, wantSentinel error, wantSubstrings ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %v containing %q", wantSentinel, wantSubstrings)
	}
	if !errors.Is(err, wantSentinel) {
		t.Fatalf("got error %q, want errors.Is(_, %v)", err, wantSentinel)
	}
	msg := err.Error()
	for _, sub := range wantSubstrings {
		if !strings.Contains(msg, sub) {
			t.Errorf("error %q missing expected diagnostic substring %q", msg, sub)
		}
	}
}

func TestProtocolSpecValidationDiagnostics(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*ProtocolSpec)
		subs   []string
	}{
		{
			name:   "unsupported version",
			mutate: func(s *ProtocolSpec) { s.Version = 99 },
			subs:   []string{"Version", "99"},
		},
		{
			name:   "empty scope",
			mutate: func(s *ProtocolSpec) { s.Scope = "" },
			subs:   []string{"Scope"},
		},
		{
			name:   "invalid utf8 in spec",
			mutate: func(s *ProtocolSpec) { s.Purpose = "bad\xffutf8" },
			subs:   []string{"invalid UTF-8", "ProtocolSpec"},
		},
		{
			name:   "return height not after work height",
			mutate: func(s *ProtocolSpec) { s.ReturnByHeight = s.WorkByHeight },
			subs:   []string{"ReturnByHeight", "WorkByHeight"},
		},
		{
			name: "v2 work height below 2",
			mutate: func(s *ProtocolSpec) {
				s.Version = ProtocolVersionV2
				s.WorkByHeight = 1
			},
			subs: []string{"v2 WorkByHeight"},
		},
		{
			name: "task binding on v1",
			mutate: func(s *ProtocolSpec) {
				s.TaskID = Hash("task-1")
				s.Generation = 1
			},
			subs: []string{"ProtocolVersionV2"},
		},
		{
			name: "task binding missing generation",
			mutate: func(s *ProtocolSpec) {
				s.Version = ProtocolVersionV2
				s.TaskID = Hash("task-1")
				s.Generation = 0
			},
			subs: []string{"Generation"},
		},
		{
			name:   "invalid dissent policy",
			mutate: func(s *ProtocolSpec) { s.DissentPolicy = "ignore" },
			subs:   []string{"DissentPolicy", `"ignore"`},
		},
		{
			name:   "role grant expires after return height",
			mutate: func(s *ProtocolSpec) { s.Roles[1].ExpiresAtHeight = s.ReturnByHeight + 1 },
			subs:   []string{"RoleGrant", `"worker"`, "ExpiresAtHeight", "ReturnByHeight"},
		},
		{
			name:   "role grant scope mismatch",
			mutate: func(s *ProtocolSpec) { s.Roles[1].Scope = "other/scope" },
			subs:   []string{"Roles[1].Scope", "ProtocolSpec.Scope"},
		},
		{
			name: "v2 missing return grant reaching ReturnByHeight",
			mutate: func(s *ProtocolSpec) {
				s.Version = ProtocolVersionV2
				s.Roles[0].ExpiresAtHeight = s.ReturnByHeight - 1
				s.Roles[1].ExpiresAtHeight = s.ReturnByHeight - 1
			},
			subs: []string{"PermitReturn", "ReturnByHeight"},
		},
		{
			name:   "worker holds review permission",
			mutate: func(s *ProtocolSpec) { s.Roles[1].Permissions = append(s.Roles[1].Permissions, PermitReview) },
			subs:   []string{"worker actor", "PermitReview"},
		},
		{
			name:   "max events below minimum",
			mutate: func(s *ProtocolSpec) { s.MaxEvents = 7 },
			subs:   []string{"MaxEvents"},
		},
		{
			name:   "empty allowed disposition",
			mutate: func(s *ProtocolSpec) { s.Return.AllowedDisposition = nil },
			subs:   []string{"AllowedDisposition"},
		},
		{
			name:   "invalid allowed disposition",
			mutate: func(s *ProtocolSpec) { s.Return.AllowedDisposition = []string{"continue", "hold"} },
			subs:   []string{"AllowedDisposition"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			tc.mutate(&f.spec)
			_, err := NewProtocol(f.spec)
			assertWrappedError(t, err, ErrProtocolSpec, tc.subs...)
		})
	}
}

func TestProtocolCommandShapeDiagnostics(t *testing.T) {
	t.Parallel()

	f := newProtocolFixture(t)
	p := enterProtocol(t, f)

	cases := []struct {
		name string
		cmd  func() ProtocolCommand
		subs []string
	}{
		{
			name: "zero height",
			cmd: func() ProtocolCommand {
				c := p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "report", "req-h0", 0)
				c.Report = &WorkReport{}
				return c
			},
			subs: []string{"ProtocolCommand.Height"},
		},
		{
			name: "missing report payload",
			cmd: func() ProtocolCommand {
				return p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "report", "req-no-report", 5)
			},
			subs: []string{`"report"`, "Report payload"},
		},
		{
			name: "missing resolution payload",
			cmd: func() ProtocolCommand {
				return p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "resolve", "req-no-res", 5)
			},
			subs: []string{`"resolve"`, "Resolution payload"},
		},
		{
			name: "payload attached to commit",
			cmd: func() ProtocolCommand {
				c := p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "commit", "req-commit-extra", 5)
				c.Report = &WorkReport{}
				return c
			},
			subs: []string{`"commit"`, "must not include a payload"},
		},
		{
			name: "unknown action",
			cmd: func() ProtocolCommand {
				return p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "bogus", "req-bogus", 5)
			},
			subs: []string{"ProtocolCommand.Action", `"bogus"`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.cmd()
			_, err := p.Apply(c, Sign(f.worker, "protocol", c), c.Height)
			assertWrappedError(t, err, ErrProtocolSpec, tc.subs...)
		})
	}
}

func TestProtocolEvidenceValidationDiagnostics(t *testing.T) {
	t.Parallel()

	t.Run("v2 report missing manifest and missing success slot", func(t *testing.T) {
		f := newProtocolFixture(t)
		f.spec.Version = ProtocolVersionV2
		p := enterProtocol(t, f)

		c := p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "report", "rep-no-manifest", 5)
		c.Report = &WorkReport{
			Outcome:    WorkCompleted,
			Stage:      "done",
			ReasonHash: Hash("ok"),
			Evidence:   []string{Hash("ev")},
		}
		_, err := p.Apply(c, Sign(f.worker, "protocol", c), c.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, "EvidenceManifest")

		c.RequestID = "rep-missing-slot"
		c.Report.Manifest = &EvidenceManifest{
			MethodHash: Hash("method"),
			Outputs:    []NamedArtifact{{Name: "other", Ref: testArtifactRef("x")}},
		}
		_, err = p.Apply(c, Sign(f.worker, "protocol", c), c.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, "SuccessArtifacts", `"answer"`)
	})

	t.Run("resolve dissent block and missing witness", func(t *testing.T) {
		f := newProtocolFixture(t)
		f.spec.DissentPolicy = "block"
		p := enterProtocol(t, f)
		reportProtocol(t, p, f, WorkCompleted)

		c := p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "resolve", "res-no-witness", 6)
		c.Resolution = &Resolution{ReportHash: Hash(p.View().Report), Outcome: "accept", ReasonHash: Hash("r")}
		_, err := p.Apply(c, Sign(f.owner, "protocol", c), c.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, "missing required witness review")

		reviewProtocol(t, p, f, true)
		c = p.Prepare(protocolPublic(f.owner).ID(), "owner", f.spec.Scope, "resolve", "res-dissent", 7)
		c.Resolution = &Resolution{ReportHash: Hash(p.View().Report), Outcome: "accept", ReasonHash: Hash("r")}
		_, err = p.Apply(c, Sign(f.owner, "protocol", c), c.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, "witness dissent", `DissentPolicy "block"`)
	})

	t.Run("return missing SuccessArtifacts and FailureArtifacts slots and v2 digest mismatch", func(t *testing.T) {
		// Accept path missing SuccessArtifacts slot & v2 output digest mismatch.
		f := newProtocolFixture(t)
		f.spec.Version = ProtocolVersionV2
		p := enterProtocol(t, f)
		ansRef := testArtifactRef("verified-answer")
		protocolApply(t, p, f.worker, "worker", "report", func(c *ProtocolCommand) {
			c.Report = &WorkReport{
				Outcome:    WorkCompleted,
				Stage:      "done",
				ReasonHash: Hash("ok"),
				Evidence:   []string{Hash("ev")},
				Manifest: &EvidenceManifest{
					MethodHash: Hash("method"),
					Outputs:    []NamedArtifact{{Name: "answer", Ref: ansRef}},
				},
			}
		})
		reviewProtocol(t, p, f, false)
		resolveProtocol(t, p, f, "accept")

		m := manifestFor(p)
		m.Artifacts = nil
		c := p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "return", "ret-no-success-slot", 8)
		c.Return = &m
		_, err := p.Apply(c, Sign(f.worker, "protocol", c), c.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, "SuccessArtifacts", `"answer"`)

		m = manifestFor(p) // wrong commitment digest compared to ansRef.Digest
		c = p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "return", "ret-digest-mismatch", 8)
		c.Return = &m
		_, err = p.Apply(c, Sign(f.worker, "protocol", c), c.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, `"answer"`, "Commitment")

		m = manifestFor(p)
		m.Artifacts[0].Commitment = ansRef.Digest
		m.Disposition = "hold"
		c = p.Prepare(protocolPublic(f.worker).ID(), "worker", f.spec.Scope, "return", "ret-bad-disp", 8)
		c.Return = &m
		_, err = p.Apply(c, Sign(f.worker, "protocol", c), c.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, "Disposition", `"hold"`)

		// Reject path missing FailureArtifacts slot.
		f2 := newProtocolFixture(t)
		p2 := enterProtocol(t, f2)
		reportProtocol(t, p2, f2, WorkFailedSafely)
		reviewProtocol(t, p2, f2, false)
		resolveProtocol(t, p2, f2, "reject")

		m2 := manifestFor(p2)
		m2.Artifacts = nil
		c2 := p2.Prepare(protocolPublic(f2.owner).ID(), "owner", f2.spec.Scope, "return", "ret-no-failure-slot", 8)
		c2.Return = &m2
		_, err = p2.Apply(c2, Sign(f2.owner, "protocol", c2), c2.Height)
		assertWrappedError(t, err, ErrProtocolEvidence, "FailureArtifacts", `"failure"`)

		// Defensive nil-manifest guard in validateReturnedOutputs.
		assertWrappedError(t, validateReturnedOutputs(ReturnManifest{}, nil), ErrProtocolEvidence, "reviewed WorkReport.Manifest")
	})

	t.Run("ArtifactRef validate and verify diagnostics", func(t *testing.T) {
		badDigest := ArtifactRef{Digest: "not-hex", Size: 3, MediaType: "text/plain"}
		assertWrappedError(t, badDigest.Validate(), ErrProtocolEvidence, "ArtifactRef.Digest")

		badMIME := ArtifactRef{Digest: Hash("x"), Size: 3, MediaType: "notamimetype"}
		assertWrappedError(t, badMIME.Validate(), ErrProtocolEvidence, "ArtifactRef.MediaType")

		ref := testArtifactRef("hello")
		assertWrappedError(t, ref.Verify(strings.NewReader("hi")), ErrProtocolEvidence, "size mismatch")
		assertWrappedError(t, ref.Verify(strings.NewReader("hello world")), ErrProtocolEvidence, "exceeds declared Size")
		assertWrappedError(t, ref.Verify(strings.NewReader("world")), ErrProtocolEvidence, "digest mismatch")
	})
}

func TestAccordSpecValidationDiagnostics(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*accordFixture)
		subs   []string
	}{
		{
			name:   "invalid height window ResolveByHeight <= VoteByHeight",
			mutate: func(fx *accordFixture) { fx.spec.ResolveByHeight = fx.spec.VoteByHeight },
			subs:   []string{"ResolveByHeight", "VoteByHeight"},
		},
		{
			name: "ProposalByHeight non-zero when AllowProposals is false",
			mutate: func(fx *accordFixture) {
				fx.spec.AllowProposals = false
				fx.spec.ProposalByHeight = 5
			},
			subs: []string{"ProposalByHeight", "AllowProposals"},
		},
		{
			name: "AllowProposals true with VoteByHeight <= ProposalByHeight",
			mutate: func(fx *accordFixture) {
				fx.spec.AllowProposals = true
				fx.spec.ProposalByHeight = fx.spec.VoteByHeight
			},
			subs: []string{"VoteByHeight", "ProposalByHeight"},
		},
		{
			name:   "empty options when proposals disabled",
			mutate: func(fx *accordFixture) { fx.spec.Options = nil },
			subs:   []string{"Options", "AllowProposals"},
		},
		{
			name: "role grant expires past ResolveByHeight",
			mutate: func(fx *accordFixture) {
				fx.spec.Roles[1].ExpiresAtHeight = fx.spec.ResolveByHeight + 1
			},
			subs: []string{"AccordRoleGrant", `"sre-vote"`, "ExpiresAtHeight", "ResolveByHeight"},
		},
		{
			name: "voter grant with zero weight",
			mutate: func(fx *accordFixture) {
				fx.spec.Roles[1].Weight = 0
			},
			subs: []string{"AccordRoleGrant", `"sre-vote"`, "Weight"},
		},
		{
			name: "resolver grant expires at VoteByHeight",
			mutate: func(fx *accordFixture) {
				fx.spec.Roles[0].ExpiresAtHeight = fx.spec.VoteByHeight
			},
			subs: []string{"AccordRoleGrant", `"release-vote"`, "VoteByHeight"},
		},
		{
			name: "no resolver grant reaches ResolveByHeight",
			mutate: func(fx *accordFixture) {
				fx.spec.Roles[0].ExpiresAtHeight = fx.spec.ResolveByHeight - 1
				fx.spec.Roles[3].ExpiresAtHeight = fx.spec.ResolveByHeight - 1
			},
			subs: []string{"AccordPermitResolve", "ResolveByHeight"},
		},
		{
			name: "independent resolver violated",
			mutate: func(fx *accordFixture) {
				fx.spec.Rules.RequireIndependentResolver = true
			},
			subs: []string{"RequireIndependentResolver"},
		},
		{
			name: "invalid OptionBinding.Disposition",
			mutate: func(fx *accordFixture) {
				fx.spec.Options[2].Binding.Disposition = "bogus-disposition"
			},
			subs: []string{"AccordOption", `"hold-release"`, "OptionBinding.Disposition", `"bogus-disposition"`},
		},
		{
			name: "embedded ProtocolSpec invalid field surfaced",
			mutate: func(fx *accordFixture) {
				bad := fx.fullSpec
				bad.Roles[1].ExpiresAtHeight = bad.ReturnByHeight + 5
				fx.spec.Options[0].Binding.ProtocolSpec = &bad
			},
			subs: []string{"AccordOption", `"full-rollout"`, "embedded ProtocolSpec", "ExpiresAtHeight", "ReturnByHeight"},
		},
		{
			name: "unknown OptionBinding.Kind",
			mutate: func(fx *accordFixture) {
				fx.spec.Options[2].Binding.Kind = BindingKind("unknown")
			},
			subs: []string{"OptionBinding.Kind", `"unknown"`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newAccordFixture(t)
			tc.mutate(&fx)
			err := fx.spec.Validate()
			assertWrappedError(t, err, ErrAccordSpec, tc.subs...)
			if tc.name == "embedded ProtocolSpec invalid field surfaced" && errors.Is(err, ErrProtocolSpec) {
				t.Fatalf("embedded ProtocolSpec error should wrap ErrAccordSpec only, not ErrProtocolSpec: %v", err)
			}
		})
	}
}

func TestAccordCommandValidationDiagnostics(t *testing.T) {
	t.Parallel()

	fx := newAccordFixture(t)
	a, err := NewAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		actor accordActor
		cmd   func() AccordCommand
		subs  []string
	}{
		{
			name:  "missing ResolvePayload",
			actor: fx.release,
			cmd: func() AccordCommand {
				return a.Prepare(fx.release.pub.ID(), "release-vote", fx.spec.Scope, "resolve", "res-nil", 10)
			},
			subs: []string{`"resolve"`, "ResolvePayload"},
		},
		{
			name:  "missing VotePayload",
			actor: fx.sre,
			cmd: func() AccordCommand {
				return a.Prepare(fx.sre.pub.ID(), "sre-vote", fx.spec.Scope, "vote", "vote-nil", 2)
			},
			subs: []string{`"vote"`, "VotePayload"},
		},
		{
			name:  "multiple payloads on vote",
			actor: fx.sre,
			cmd: func() AccordCommand {
				c := a.Prepare(fx.sre.pub.ID(), "sre-vote", fx.spec.Scope, "vote", "vote-multi", 2)
				c.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: Hash("r")}
				c.Resolve = &ResolvePayload{ReasonHash: Hash("r")}
				return c
			},
			subs: []string{`"vote"`, "only VotePayload"},
		},
		{
			name:  "attest payload missing handoff and protocol",
			actor: fx.sre,
			cmd: func() AccordCommand {
				c := a.Prepare(fx.sre.pub.ID(), "sre-vote", fx.spec.Scope, "attest", "att-empty", 2)
				c.Attest = &AttestPayload{EvidenceID: "ev-1"}
				return c
			},
			subs: []string{"AttestPayload", "Handoff or Protocol"},
		},
		{
			name:  "invalid VotePayload.Position",
			actor: fx.sre,
			cmd: func() AccordCommand {
				c := a.Prepare(fx.sre.pub.ID(), "sre-vote", fx.spec.Scope, "vote", "vote-bad-pos", 2)
				c.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotPosition("maybe"), RationaleHash: Hash("r")}
				return c
			},
			subs: []string{"VotePayload.Position", `"maybe"`},
		},
		{
			name:  "invalid ResolvePayload.ReasonHash",
			actor: fx.release,
			cmd: func() AccordCommand {
				c := a.Prepare(fx.release.pub.ID(), "release-vote", fx.spec.Scope, "resolve", "res-bad-hash", 10)
				c.Resolve = &ResolvePayload{ReasonHash: "not-a-hash"}
				return c
			},
			subs: []string{"ResolvePayload.ReasonHash"},
		},
		{
			name:  "invalid ExpirePayload.ReasonHash",
			actor: fx.release,
			cmd: func() AccordCommand {
				c := a.Prepare(fx.release.pub.ID(), "release-vote", fx.spec.Scope, "expire", "exp-bad-hash", 20)
				c.Expire = &ExpirePayload{ReasonHash: "not-a-hash"}
				return c
			},
			subs: []string{"ExpirePayload.ReasonHash"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd()
			sig := Sign(tc.actor.id, AccordCommandDomain, cmd)
			_, applyErr := a.Apply(cmd, sig, cmd.Height)
			assertWrappedError(t, applyErr, ErrAccordSpec, tc.subs...)
		})
	}

	// SignAccordCommand should also return the wrapped shape diagnostic.
	badCmd := a.Prepare(fx.release.pub.ID(), "release-vote", fx.spec.Scope, "resolve", "sign-no-resolve", 10)
	_, signErr := SignAccordCommand(fx.release.id, badCmd)
	assertWrappedError(t, signErr, ErrAccordSpec, `"resolve"`, "ResolvePayload")
}
