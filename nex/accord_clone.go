package nex

import "slices"

// --- Explicit typed deep cloners (zero JSON round-trip; preserves nil vs [] on embedded structs) ---

func cloneProtocolSpec(s ProtocolSpec) ProtocolSpec {
	out := s
	if s.Participants != nil {
		out.Participants = make([]Public, len(s.Participants))
		for i, p := range s.Participants {
			out.Participants[i] = clonePublic(p)
		}
	}
	if s.Roles != nil {
		out.Roles = make([]RoleGrant, len(s.Roles))
		for i, r := range s.Roles {
			r.Permissions = slices.Clone(r.Permissions)
			out.Roles[i] = r
		}
	}
	out.Resources = slices.Clone(s.Resources)
	out.RequiredWitnesses = slices.Clone(s.RequiredWitnesses)
	out.Return.SuccessArtifacts = slices.Clone(s.Return.SuccessArtifacts)
	out.Return.FailureArtifacts = slices.Clone(s.Return.FailureArtifacts)
	out.Return.AllowedDisposition = slices.Clone(s.Return.AllowedDisposition)
	return out
}

func cloneProtocolBundle(b ProtocolBundle) ProtocolBundle {
	out := ProtocolBundle{Spec: cloneProtocolSpec(b.Spec)}
	if b.Events != nil {
		out.Events = make([]ProtocolEvent, len(b.Events))
		for i, e := range b.Events {
			ce := ProtocolEvent{
				Command:     e.Command,
				Signature:   slices.Clone(e.Signature),
				ReceiptHash: e.ReceiptHash,
			}
			if e.Command.Report != nil {
				r := *e.Command.Report
				r.Evidence = slices.Clone(r.Evidence)
				r.Resources = slices.Clone(r.Resources)
				r.BreachClaims = slices.Clone(r.BreachClaims)
				if r.Manifest != nil {
					m := *r.Manifest
					m.Inputs = slices.Clone(m.Inputs)
					m.Outputs = slices.Clone(m.Outputs)
					m.Claims = slices.Clone(m.Claims)
					r.Manifest = &m
				}
				if r.Attestation != nil {
					att := *r.Attestation
					r.Attestation = &att
				}
				ce.Command.Report = &r
			}
			if e.Command.Review != nil {
				rv := *e.Command.Review
				if rv.Attestation != nil {
					att := *rv.Attestation
					rv.Attestation = &att
				}
				ce.Command.Review = &rv
			}
			if e.Command.Resolution != nil {
				res := *e.Command.Resolution
				ce.Command.Resolution = &res
			}
			if e.Command.Return != nil {
				ret := *e.Command.Return
				ret.Evidence = slices.Clone(ret.Evidence)
				ret.Resources = slices.Clone(ret.Resources)
				ret.SafeAssumptions = slices.Clone(ret.SafeAssumptions)
				ret.Artifacts = slices.Clone(ret.Artifacts)
				ret.SuccessorSpecs = slices.Clone(ret.SuccessorSpecs)
				ce.Command.Return = &ret
			}
			if e.Command.Incomplete != nil {
				inc := *e.Command.Incomplete
				inc.Evidence = slices.Clone(inc.Evidence)
				inc.Artifacts = slices.Clone(inc.Artifacts)
				ce.Command.Incomplete = &inc
			}
			out.Events[i] = ce
		}
	}
	return out
}

func cloneTaskSpec(t TaskSpec) TaskSpec {
	out := t
	out.Authority = clonePublic(t.Authority)
	out.Outputs = slices.Clone(t.Outputs)
	out.FailureOutputs = slices.Clone(t.FailureOutputs)
	out.Dependencies = slices.Clone(t.Dependencies)
	out.PlannedDependencies = slices.Clone(t.PlannedDependencies)
	out.GateDependencies = slices.Clone(t.GateDependencies)
	return out
}

func cloneTaskHandoff(h TaskHandoff) TaskHandoff {
	out := h
	out.Task = cloneTaskSpec(h.Task)
	out.Claim.ResolvedDependencies = slices.Clone(h.Claim.ResolvedDependencies)
	out.Claim.ParentLease = cloneParentLeaseRef(h.Claim.ParentLease)
	out.Claim.Envelope = cloneAttenuatedEnvelope(h.Claim.Envelope)
	out.ClaimSignature = slices.Clone(h.ClaimSignature)
	out.Protocol = cloneProtocolBundle(h.Protocol)
	out.Result.Lease = cloneTaskLease(h.Result.Lease)
	out.Result.Artifacts = slices.Clone(h.Result.Artifacts)
	return out
}

func cloneEvidencePredicate(p EvidencePredicate) EvidencePredicate {
	out := p
	out.Outcomes = slices.Clone(p.Outcomes)
	out.Dispositions = slices.Clone(p.Dispositions)
	return out
}

func cloneOptionGuard(g OptionGuard) OptionGuard {
	var out OptionGuard
	if len(g.AllOf) > 0 {
		out.AllOf = make([]EvidencePredicate, len(g.AllOf))
		for i, p := range g.AllOf {
			out.AllOf[i] = cloneEvidencePredicate(p)
		}
	}
	if len(g.AnyOf) > 0 {
		out.AnyOf = make([]EvidencePredicate, len(g.AnyOf))
		for i, p := range g.AnyOf {
			out.AnyOf[i] = cloneEvidencePredicate(p)
		}
	}
	return out
}

func cloneOptionBinding(b OptionBinding) OptionBinding {
	out := b
	if b.ProtocolSpec != nil {
		ps := cloneProtocolSpec(*b.ProtocolSpec)
		out.ProtocolSpec = &ps
	}
	if b.TaskSpec != nil {
		ts := cloneTaskSpec(*b.TaskSpec)
		out.TaskSpec = &ts
	}
	return out
}

func cloneAccordOption(o AccordOption) AccordOption {
	out := o
	out.Guard = cloneOptionGuard(o.Guard)
	if len(o.ExtraMandatoryRoles) > 0 {
		out.ExtraMandatoryRoles = slices.Clone(o.ExtraMandatoryRoles)
	} else {
		out.ExtraMandatoryRoles = nil
	}
	out.Binding = cloneOptionBinding(o.Binding)
	return out
}

func cloneDecisionRules(r DecisionRules) DecisionRules {
	out := r
	if len(r.MandatoryRoles) > 0 {
		out.MandatoryRoles = slices.Clone(r.MandatoryRoles)
	} else {
		out.MandatoryRoles = nil
	}
	if len(r.Veto.AllowedDomainRoles) > 0 {
		out.Veto.AllowedDomainRoles = slices.Clone(r.Veto.AllowedDomainRoles)
	} else {
		out.Veto.AllowedDomainRoles = nil
	}
	return out
}

func cloneAccordSpec(s AccordSpec) AccordSpec {
	out := s
	if len(s.Participants) > 0 {
		out.Participants = make([]Public, len(s.Participants))
		for i, p := range s.Participants {
			out.Participants[i] = clonePublic(p)
		}
	} else {
		out.Participants = nil
	}
	if len(s.Roles) > 0 {
		out.Roles = make([]AccordRoleGrant, len(s.Roles))
		for i, g := range s.Roles {
			cg := g
			if len(g.DomainRoles) > 0 {
				cg.DomainRoles = slices.Clone(g.DomainRoles)
			} else {
				cg.DomainRoles = nil
			}
			cg.Permissions = slices.Clone(g.Permissions)
			out.Roles[i] = cg
		}
	} else {
		out.Roles = nil
	}
	if len(s.Evidence) > 0 {
		out.Evidence = slices.Clone(s.Evidence)
	} else {
		out.Evidence = nil
	}
	if len(s.Options) > 0 {
		out.Options = make([]AccordOption, len(s.Options))
		for i, o := range s.Options {
			out.Options[i] = cloneAccordOption(o)
		}
	} else {
		out.Options = nil
	}
	out.Rules = cloneDecisionRules(s.Rules)
	out.SealedTally = cloneSealedTallyConfig(s.SealedTally)
	return out
}

func cloneAccordCommand(c AccordCommand) AccordCommand {
	out := c
	if c.Propose != nil {
		p := ProposePayload{Option: cloneAccordOption(c.Propose.Option)}
		out.Propose = &p
	}
	if c.Attest != nil {
		a := AttestPayload{EvidenceID: c.Attest.EvidenceID}
		if c.Attest.Handoff != nil {
			h := cloneTaskHandoff(*c.Attest.Handoff)
			a.Handoff = &h
		}
		if c.Attest.Protocol != nil {
			pb := cloneProtocolBundle(*c.Attest.Protocol)
			a.Protocol = &pb
		}
		out.Attest = &a
	}
	if c.Vote != nil {
		v := *c.Vote
		v.Sealed = cloneSealedBallotPayload(c.Vote.Sealed)
		out.Vote = &v
	}
	if c.Veto != nil {
		v := *c.Veto
		if len(v.EvidenceIDs) > 0 {
			v.EvidenceIDs = slices.Clone(v.EvidenceIDs)
		} else {
			v.EvidenceIDs = nil
		}
		v.DissentRandomness = slices.Clone(c.Veto.DissentRandomness)
		out.Veto = &v
	}
	if c.Resolve != nil {
		r := *c.Resolve
		r.SealedTally = cloneSealedTallyProof(c.Resolve.SealedTally)
		out.Resolve = &r
	}
	if c.Expire != nil {
		ex := *c.Expire
		out.Expire = &ex
	}
	return out
}

func cloneAccordEvents(events []AccordEvent) []AccordEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]AccordEvent, len(events))
	for i, e := range events {
		out[i] = AccordEvent{
			Command:     cloneAccordCommand(e.Command),
			Signature:   slices.Clone(e.Signature),
			ReceiptHash: e.ReceiptHash,
		}
	}
	return out
}

func cloneVerifiedEvidenceFact(f VerifiedEvidenceFact) VerifiedEvidenceFact {
	out := f
	out.DissentingWitnesses = cloneNonEmptyStrings(f.DissentingWitnesses)
	out.ReviewingWitnesses = cloneNonEmptyStrings(f.ReviewingWitnesses)
	out.MissingWitnesses = cloneNonEmptyStrings(f.MissingWitnesses)
	out.Participants = cloneNonEmptyStrings(f.Participants)
	if len(f.Artifacts) > 0 {
		out.Artifacts = slices.Clone(f.Artifacts)
	} else {
		out.Artifacts = nil
	}
	if len(f.ArtifactRefs) > 0 {
		out.ArtifactRefs = slices.Clone(f.ArtifactRefs)
	} else {
		out.ArtifactRefs = nil
	}
	out.SuccessorSpecs = cloneNonEmptyStrings(f.SuccessorSpecs)
	return out
}

func cloneRecordedVote(v RecordedVote) RecordedVote {
	out := v
	out.DomainRoles = cloneNonEmptyStrings(v.DomainRoles)
	return out
}

func cloneRecordedVeto(v RecordedVeto) RecordedVeto {
	out := v
	out.DomainRoles = cloneNonEmptyStrings(v.DomainRoles)
	out.EvidenceIDs = cloneNonEmptyStrings(v.EvidenceIDs)
	return out
}

func cloneOptionTally(t OptionTally) OptionTally {
	out := t
	out.SatisfiedEvidenceIDs = cloneNonEmptyStrings(t.SatisfiedEvidenceIDs)
	if len(t.FailedPredicates) > 0 {
		out.FailedPredicates = slices.Clone(t.FailedPredicates)
	} else {
		out.FailedPredicates = nil
	}
	out.Approvers = cloneNonEmptyStrings(t.Approvers)
	out.Dissenters = cloneNonEmptyStrings(t.Dissenters)
	out.Abstainers = cloneNonEmptyStrings(t.Abstainers)
	out.MissingRoles = cloneNonEmptyStrings(t.MissingRoles)
	out.Vetoers = cloneNonEmptyStrings(t.Vetoers)
	out.DisqualificationReasons = cloneNonEmptyStrings(t.DisqualificationReasons)
	return out
}

func cloneAccordOutcome(o *AccordOutcome) *AccordOutcome {
	if o == nil {
		return nil
	}
	out := *o
	if o.WinningBinding != nil {
		wb := cloneOptionBinding(*o.WinningBinding)
		out.WinningBinding = &wb
	}
	if len(o.Tallies) > 0 {
		out.Tallies = make([]OptionTally, len(o.Tallies))
		for i, t := range o.Tallies {
			out.Tallies[i] = cloneOptionTally(t)
		}
	} else {
		out.Tallies = nil
	}
	if len(o.WinningOptionDissents) > 0 {
		out.WinningOptionDissents = make([]RecordedVote, len(o.WinningOptionDissents))
		for i, v := range o.WinningOptionDissents {
			out.WinningOptionDissents[i] = cloneRecordedVote(v)
		}
	} else {
		out.WinningOptionDissents = nil
	}
	if len(o.WinningOptionVetoes) > 0 {
		out.WinningOptionVetoes = make([]RecordedVeto, len(o.WinningOptionVetoes))
		for i, v := range o.WinningOptionVetoes {
			out.WinningOptionVetoes[i] = cloneRecordedVeto(v)
		}
	} else {
		out.WinningOptionVetoes = nil
	}
	if len(o.EvidenceSummary) > 0 {
		out.EvidenceSummary = make([]VerifiedEvidenceFact, len(o.EvidenceSummary))
		for i, f := range o.EvidenceSummary {
			out.EvidenceSummary[i] = cloneVerifiedEvidenceFact(f)
		}
	} else {
		out.EvidenceSummary = nil
	}
	out.TiedOptionIDs = cloneNonEmptyStrings(o.TiedOptionIDs)
	return &out
}

func cloneAccordView(v AccordView) AccordView {
	out := v
	if len(v.Options) > 0 {
		out.Options = make([]RecordedOption, len(v.Options))
		for i, ro := range v.Options {
			out.Options[i] = RecordedOption{
				Option:           cloneAccordOption(ro.Option),
				ProposedBy:       ro.ProposedBy,
				ProposedAtHeight: ro.ProposedAtHeight,
			}
		}
	} else {
		out.Options = nil
	}
	if len(v.Evidence) > 0 {
		out.Evidence = make([]VerifiedEvidenceFact, len(v.Evidence))
		for i, f := range v.Evidence {
			out.Evidence[i] = cloneVerifiedEvidenceFact(f)
		}
	} else {
		out.Evidence = nil
	}
	if len(v.Votes) > 0 {
		out.Votes = make([]RecordedVote, len(v.Votes))
		for i, vote := range v.Votes {
			out.Votes[i] = cloneRecordedVote(vote)
		}
	} else {
		out.Votes = nil
	}
	out.SealedBallots = cloneRecordedSealedBallots(v.SealedBallots)
	if len(v.Vetoes) > 0 {
		out.Vetoes = make([]RecordedVeto, len(v.Vetoes))
		for i, veto := range v.Vetoes {
			out.Vetoes[i] = cloneRecordedVeto(veto)
		}
	} else {
		out.Vetoes = nil
	}
	out.Outcome = cloneAccordOutcome(v.Outcome)
	return out
}

func cloneNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return slices.Clone(in)
}
