package nex

import "slices"

// --- Explicit typed deep cloners (zero JSON round-trip; preserves nil vs [] on embedded structs) ---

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
	if b.ProtocolSpecV3 != nil {
		ps3 := cloneProtocolSpecV3(*b.ProtocolSpecV3)
		out.ProtocolSpecV3 = &ps3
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

func cloneNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return slices.Clone(in)
}
