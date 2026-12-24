package nex

import (
	"errors"
	"fmt"

	"github.com/WillBeebe/nexum/v3/nex/internal/coordcore"
)

const (
	maxSubLeaseLineage = 64
	maxSubLeasePaths   = 128
	maxSubLeasePathLen = 512
	maxSubLeaseDepth   = 1024
)

// ErrSubLease reports a fail-closed violation of NX-5 attenuated sublease
// bounds (path prefix escape, budget escalation, depth overflow, cycle, or
// cross-tree worker/witness lineage separation-of-duties breach).
var ErrSubLease = errors.New("nex: attenuated sublease violation")

// ParentLeaseRef cryptographically binds a delegated sub-task ClaimRequest and
// TaskLease to its authorizing parent lease and ancestor worker/witness lineage.
type ParentLeaseRef struct {
	ParentGoalID      string   `json:"parent_goal_id"`
	ParentTaskID      string   `json:"parent_task_id"`
	ParentGeneration  uint64   `json:"parent_generation"`
	ParentWorkerID    string   `json:"parent_worker_id"`
	ParentProtocolID  string   `json:"parent_protocol_id"`
	AncestorWorkers   []string `json:"ancestor_workers,omitempty"`
	AncestorWitnesses []string `json:"ancestor_witnesses,omitempty"`
}

// AttenuatedEnvelope declares monotonically narrowed authority bounds
// enforced fail-closed inside checkAttempt and VerifyTaskHandoff.
type AttenuatedEnvelope struct {
	PathPrefixes         []string `json:"path_prefixes,omitempty"`
	MaxBudgetUnits       uint64   `json:"max_budget_units,omitempty"`
	MaxDepth             int      `json:"max_depth,omitempty"`
	CurrentDepth         int      `json:"current_depth,omitempty"`
	ParentPathPrefixes   []string `json:"parent_path_prefixes,omitempty"`
	ParentMaxBudgetUnits uint64   `json:"parent_max_budget_units,omitempty"`
	ParentMaxDepth       int      `json:"parent_max_depth,omitempty"`
}

func toCoordParentRef(p *ParentLeaseRef) (bool, coordcore.ParentLeaseRefSpec) {
	if p == nil {
		return false, coordcore.ParentLeaseRefSpec{}
	}
	return true, coordcore.ParentLeaseRefSpec{
		ParentGoalId: p.ParentGoalID, ParentTaskId: p.ParentTaskID, ParentGeneration: p.ParentGeneration,
		ParentWorkerId: p.ParentWorkerID, ParentProtocolId: p.ParentProtocolID,
		AncestorWorkers: p.AncestorWorkers, AncestorWitnesses: p.AncestorWitnesses,
	}
}

func toCoordEnvelope(e *AttenuatedEnvelope) (bool, coordcore.AttenuatedEnvelopeSpec) {
	if e == nil {
		return false, coordcore.AttenuatedEnvelopeSpec{}
	}
	return true, coordcore.AttenuatedEnvelopeSpec{
		PathPrefixes: e.PathPrefixes, MaxBudgetUnits: e.MaxBudgetUnits, MaxDepth: int64(e.MaxDepth),
		CurrentDepth: int64(e.CurrentDepth), ParentPathPrefixes: e.ParentPathPrefixes,
		ParentMaxBudgetUnits: e.ParentMaxBudgetUnits, ParentMaxDepth: int64(e.ParentMaxDepth),
	}
}

func toCoordTaskLease(l TaskLease) coordcore.TaskLeaseSpec {
	hasP, p := toCoordParentRef(l.ParentLease)
	hasE, e := toCoordEnvelope(l.Envelope)
	return coordcore.TaskLeaseSpec{
		GoalId: l.GoalID, TaskId: l.TaskID, ProtocolId: l.ProtocolID, WorkerId: l.WorkerID,
		RequestId: l.RequestID, Generation: l.Generation, LeaseUntilHeight: l.LeaseUntilHeight,
		HasParent: hasP, Parent: p, HasEnvelope: hasE, Envelope: e,
	}
}

func dedupWitnessesForCoord(parentWitnesses []string) ([]string, error) {
	if len(parentWitnesses) <= 256 {
		return parentWitnesses, nil
	}
	seen := make(map[string]bool, 65)
	out := make([]string, 0, 65)
	for _, w := range parentWitnesses {
		if !protocolHash(w) {
			return nil, fmt.Errorf("%w: invalid parent witness ID %q", ErrSubLease, w)
		}
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
			if len(out) > maxSubLeaseLineage {
				return out, nil
			}
		}
	}
	return out, nil
}

// CanonicalSubLeasePath validates and canonicalizes a relative POSIX path prefix.
func CanonicalSubLeasePath(raw string) (string, error) {
	res, err := coordcore.TryCanonicalSubleasePath(raw)
	if err != nil || !res.Ok {
		return "", fmt.Errorf("%w: invalid path prefix %q", ErrSubLease, raw)
	}
	return res.Val, nil
}

// SubLeasePathContained reports whether child is canonically valid and
// contained within parent on a strict POSIX path-segment boundary.
func SubLeasePathContained(child, parent string) bool {
	ok, err := coordcore.TrySubleasePathContained(child, parent)
	return err == nil && ok
}

// ValidateAttenuatedEnvelope verifies path containment, budget monotonicity,
// and depth narrowing fail-closed.
func ValidateAttenuatedEnvelope(env *AttenuatedEnvelope, hasParent bool) error {
	if env == nil {
		return nil
	}
	_, spec := toCoordEnvelope(env)
	res, err := coordcore.TryValidateAttenuatedEnvelope(spec, hasParent)
	if err != nil || !res.Ok {
		return fmt.Errorf("%w: attenuated envelope rejected", ErrSubLease)
	}
	return nil
}

func checkSubLeaseAttempt(request ClaimRequest, spec ProtocolSpecV3) error {
	if request.ParentLease == nil && request.Envelope == nil {
		return nil
	}
	hasP, p := toCoordParentRef(request.ParentLease)
	hasE, e := toCoordEnvelope(request.Envelope)
	seenW, seenT := make(map[string]bool), make(map[string]bool)
	var workers, witnesses []string
	for _, st := range spec.Stages {
		for _, w := range st.AllowedWorkers {
			if !seenW[w] {
				seenW[w] = true
				workers = append(workers, w)
			}
		}
		for _, wit := range st.AllowedWitnesses {
			if !seenT[wit] {
				seenT[wit] = true
				witnesses = append(witnesses, wit)
			}
		}
	}
	res, err := coordcore.TryCheckSubleaseAttempt(hasP, p, hasE, e, request.GoalID, request.TaskID, request.ProtocolID, request.WorkerID, workers, witnesses)
	if err != nil || !res.Ok {
		return fmt.Errorf("%w: %w", ErrTaskResult, ErrSubLease)
	}
	return nil
}

func validateSubLeaseCheckpoint(lease TaskLease) error {
	if lease.ParentLease == nil && lease.Envelope == nil {
		return nil
	}
	res, err := coordcore.TryValidateSubleaseCheckpoint(toCoordTaskLease(lease))
	if err != nil || !res.Ok {
		return ErrCorruptStore
	}
	return nil
}

// DeriveParentLeaseRef constructs a canonical ParentLeaseRef from an active parent TaskLease.
func DeriveParentLeaseRef(parent TaskLease, parentWitnesses []string) (*ParentLeaseRef, error) {
	pw, err := dedupWitnessesForCoord(parentWitnesses)
	if err != nil {
		return nil, err
	}
	res, err := coordcore.TryDeriveParentLeaseRef(toCoordTaskLease(parent), pw)
	if err != nil || !res.Ok {
		return nil, fmt.Errorf("%w: cannot derive parent lease ref", ErrSubLease)
	}
	v := res.Val
	return &ParentLeaseRef{
		ParentGoalID: v.ParentGoalId, ParentTaskID: v.ParentTaskId, ParentGeneration: v.ParentGeneration,
		ParentWorkerID: v.ParentWorkerId, ParentProtocolID: v.ParentProtocolId,
		AncestorWorkers: cloneNonEmptyStrings(v.AncestorWorkers), AncestorWitnesses: cloneNonEmptyStrings(v.AncestorWitnesses),
	}, nil
}

// NarrowAttenuatedEnvelope derives a monotonically narrowed child AttenuatedEnvelope.
func NarrowAttenuatedEnvelope(parent *AttenuatedEnvelope, pathPrefixes []string, maxBudgetUnits uint64, maxDepth int) (*AttenuatedEnvelope, error) {
	hasP, pSpec := toCoordEnvelope(parent)
	res, err := coordcore.TryNarrowAttenuatedEnvelope(hasP, pSpec, pathPrefixes, maxBudgetUnits, int64(maxDepth))
	if err != nil || !res.Ok {
		return nil, fmt.Errorf("%w: cannot narrow attenuated envelope", ErrSubLease)
	}
	v := res.Val
	return &AttenuatedEnvelope{
		PathPrefixes: cloneNonEmptyStrings(v.PathPrefixes), MaxBudgetUnits: v.MaxBudgetUnits,
		MaxDepth: int(v.MaxDepth), CurrentDepth: int(v.CurrentDepth),
		ParentPathPrefixes:   cloneNonEmptyStrings(v.ParentPathPrefixes),
		ParentMaxBudgetUnits: v.ParentMaxBudgetUnits, ParentMaxDepth: int(v.ParentMaxDepth),
	}, nil
}

// VerifySubLeaseChain verifies across stores that child truthfully references parent
// and monotonically narrows parent's lineage and AttenuatedEnvelope.
func VerifySubLeaseChain(parent, child TaskLease, parentWitnesses []string) error {
	pw, err := dedupWitnessesForCoord(parentWitnesses)
	if err != nil {
		return err
	}
	res, err := coordcore.TryVerifySubleaseChain(toCoordTaskLease(parent), toCoordTaskLease(child), pw)
	if err != nil || !res.Ok {
		return fmt.Errorf("%w: sublease chain verification failed", ErrSubLease)
	}
	return nil
}

// TaskLeasesEqual reports deep value equality between two TaskLease values.
func TaskLeasesEqual(a, b TaskLease) bool {
	ok, err := coordcore.TryTaskLeasesEqual(toCoordTaskLease(a), toCoordTaskLease(b))
	if err == nil {
		return ok
	}
	return Hash(cloneTaskLease(a)) == Hash(cloneTaskLease(b))
}

func cloneParentLeaseRef(in *ParentLeaseRef) *ParentLeaseRef {
	if in == nil {
		return nil
	}
	out := *in
	out.AncestorWorkers = cloneNonEmptyStrings(in.AncestorWorkers)
	out.AncestorWitnesses = cloneNonEmptyStrings(in.AncestorWitnesses)
	return &out
}

func cloneAttenuatedEnvelope(in *AttenuatedEnvelope) *AttenuatedEnvelope {
	if in == nil {
		return nil
	}
	out := *in
	out.PathPrefixes = cloneNonEmptyStrings(in.PathPrefixes)
	out.ParentPathPrefixes = cloneNonEmptyStrings(in.ParentPathPrefixes)
	return &out
}

func cloneTaskLease(in TaskLease) TaskLease {
	out := in
	out.ParentLease = cloneParentLeaseRef(in.ParentLease)
	out.Envelope = cloneAttenuatedEnvelope(in.Envelope)
	return out
}

func validSubLeaseStrings(p *ParentLeaseRef, e *AttenuatedEnvelope) bool {
	if p != nil {
		if !validUTF8NoNUL(p.ParentGoalID) || !validUTF8NoNUL(p.ParentTaskID) ||
			!validUTF8NoNUL(p.ParentWorkerID) || !validUTF8NoNUL(p.ParentProtocolID) {
			return false
		}
		for _, s := range p.AncestorWorkers {
			if !validUTF8NoNUL(s) {
				return false
			}
		}
		for _, s := range p.AncestorWitnesses {
			if !validUTF8NoNUL(s) {
				return false
			}
		}
	}
	if e != nil {
		for _, s := range e.PathPrefixes {
			if !validUTF8NoNUL(s) {
				return false
			}
		}
		for _, s := range e.ParentPathPrefixes {
			if !validUTF8NoNUL(s) {
				return false
			}
		}
	}
	return true
}
