package nex

import (
	"errors"
	"fmt"
	"slices"
	"strings"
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
// Leaving ParentLease nil on ClaimRequest / TaskLease preserves 100% v2.4
// wire-format, hash, signature, and validation behavior.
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
// (canonical relative path prefixes, budget ceiling, and delegation depth)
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

// CanonicalSubLeasePath validates and canonicalizes a relative POSIX path
// prefix for AttenuatedEnvelope path containment.
//
// It fails closed on empty strings, leading/trailing whitespace, invalid UTF-8,
// NUL/control runes, backslashes, URI schemes (file://), absolute paths,
// Windows drive prefixes, any ".." traversal segment, non-root "." segments,
// empty segments ("//"), or paths exceeding 512 bytes. A single trailing "/"
// on a non-root path is normalized away (e.g. "nex/" -> "nex"). Exact "."
// denotes the workspace root.
func CanonicalSubLeasePath(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > maxSubLeasePathLen || !validUTF8NoControl(raw) || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%w: invalid path prefix %q", ErrSubLease, raw)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: backslash forbidden in path prefix %q", ErrSubLease, raw)
	}
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "file://") || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: absolute or URI path forbidden %q", ErrSubLease, raw)
	}
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return "", fmt.Errorf("%w: drive-qualified path forbidden %q", ErrSubLease, raw)
	}
	if raw == "." {
		return ".", nil
	}
	trimmed := raw
	if strings.HasSuffix(trimmed, "/") {
		trimmed = strings.TrimSuffix(trimmed, "/")
		if trimmed == "" || strings.HasSuffix(trimmed, "/") {
			return "", fmt.Errorf("%w: non-canonical trailing slash in path prefix %q", ErrSubLease, raw)
		}
	}
	segs := strings.Split(trimmed, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: forbidden path segment %q in %q", ErrSubLease, seg, raw)
		}
	}
	return trimmed, nil
}

// SubLeasePathContained reports whether child is canonically valid and
// contained within parent on a strict POSIX path-segment boundary.
func SubLeasePathContained(child, parent string) bool {
	c, err := CanonicalSubLeasePath(child)
	if err != nil {
		return false
	}
	p, err := CanonicalSubLeasePath(parent)
	if err != nil {
		return false
	}
	return canonicalPathContained(c, p)
}

func canonicalPathContained(child, parent string) bool {
	if parent == "." {
		return true
	}
	if child == "." {
		return false
	}
	return child == parent || strings.HasPrefix(child, parent+"/")
}

func canonicalizeSubLeasePaths(paths []string) ([]string, error) {
	if len(paths) > maxSubLeasePaths {
		return nil, fmt.Errorf("%w: too many path prefixes (%d > %d)", ErrSubLease, len(paths), maxSubLeasePaths)
	}
	if len(paths) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, raw := range paths {
		c, err := CanonicalSubLeasePath(raw)
		if err != nil {
			return nil, err
		}
		if seen[c] {
			return nil, fmt.Errorf("%w: duplicate path prefix %q", ErrSubLease, c)
		}
		seen[c] = true
		out = append(out, c)
	}
	return out, nil
}

// ValidateAttenuatedEnvelope verifies path containment, budget monotonicity,
// and depth narrowing fail-closed. When hasParent is false (root lease), all
// Parent* bounds and CurrentDepth must be zero/empty.
func ValidateAttenuatedEnvelope(env *AttenuatedEnvelope, hasParent bool) error {
	if env == nil {
		return nil
	}
	if env.CurrentDepth < 0 || env.MaxDepth < 0 || env.ParentMaxDepth < 0 {
		return fmt.Errorf("%w: negative depth bound", ErrSubLease)
	}
	if env.CurrentDepth > maxSubLeaseDepth || env.MaxDepth > maxSubLeaseDepth || env.ParentMaxDepth > maxSubLeaseDepth {
		return fmt.Errorf("%w: depth bound exceeds maximum %d", ErrSubLease, maxSubLeaseDepth)
	}
	childPaths, err := canonicalizeSubLeasePaths(env.PathPrefixes)
	if err != nil {
		return err
	}
	parentPaths, err := canonicalizeSubLeasePaths(env.ParentPathPrefixes)
	if err != nil {
		return err
	}

	if !hasParent {
		if len(parentPaths) > 0 || env.ParentMaxBudgetUnits != 0 || env.ParentMaxDepth != 0 {
			return fmt.Errorf("%w: parent envelope bounds require parent_lease", ErrSubLease)
		}
		if env.CurrentDepth != 0 {
			return fmt.Errorf("%w: root lease current_depth must be 0, got %d", ErrSubLease, env.CurrentDepth)
		}
		return nil
	}

	// (a) Path prefix narrowing: when parent declares path prefixes, child must
	// remain non-empty and every child prefix must fall within at least one parent prefix.
	if len(parentPaths) > 0 {
		if len(childPaths) == 0 {
			return fmt.Errorf("%w: cannot drop parent path_prefixes restriction", ErrSubLease)
		}
		for _, cp := range childPaths {
			contained := false
			for _, pp := range parentPaths {
				if canonicalPathContained(cp, pp) {
					contained = true
					break
				}
			}
			if !contained {
				return fmt.Errorf("%w: path prefix %q escapes parent_path_prefixes", ErrSubLease, cp)
			}
		}
	}

	// (b) Budget ceiling narrowing: when parent cap > 0, child must keep a
	// positive cap <= parent cap (0 would silently drop the parent cap).
	if env.ParentMaxBudgetUnits > 0 {
		if env.MaxBudgetUnits == 0 || env.MaxBudgetUnits > env.ParentMaxBudgetUnits {
			return fmt.Errorf("%w: max_budget_units %d exceeds parent_max_budget_units %d", ErrSubLease, env.MaxBudgetUnits, env.ParentMaxBudgetUnits)
		}
	}

	// (c) Depth narrowing: CurrentDepth <= MaxDepth <= ParentMaxDepth, and when
	// parent enforces a depth limit (ParentMaxDepth > 0), a child must advance
	// depth (CurrentDepth >= 1) to prevent infinite depth-0 delegation.
	if env.CurrentDepth > env.MaxDepth {
		return fmt.Errorf("%w: current_depth %d exceeds max_depth %d", ErrSubLease, env.CurrentDepth, env.MaxDepth)
	}
	if env.MaxDepth > env.ParentMaxDepth {
		return fmt.Errorf("%w: max_depth %d exceeds parent_max_depth %d", ErrSubLease, env.MaxDepth, env.ParentMaxDepth)
	}
	if env.ParentMaxDepth > 0 && env.CurrentDepth < 1 {
		return fmt.Errorf("%w: delegated sublease current_depth must be >= 1 when parent_max_depth=%d", ErrSubLease, env.ParentMaxDepth)
	}
	return nil
}

func validateParentLeaseRefFields(p *ParentLeaseRef, goalID, taskID, protocolID string) error {
	if p == nil {
		return nil
	}
	if !protocolHash(p.ParentGoalID) || !protocolHash(p.ParentTaskID) ||
		p.ParentGeneration == 0 || !protocolHash(p.ParentWorkerID) ||
		!protocolHash(p.ParentProtocolID) {
		return fmt.Errorf("%w: invalid parent_lease identifiers or generation", ErrSubLease)
	}
	if (p.ParentGoalID == goalID && p.ParentTaskID == taskID) || p.ParentProtocolID == protocolID {
		return fmt.Errorf("%w: parent_lease self-reference cycle", ErrSubLease)
	}
	if !uniqueStrings(p.AncestorWorkers, maxSubLeaseLineage, protocolHash) {
		return fmt.Errorf("%w: invalid or duplicate ancestor_workers", ErrSubLease)
	}
	if !uniqueStrings(p.AncestorWitnesses, maxSubLeaseLineage, protocolHash) {
		return fmt.Errorf("%w: invalid or duplicate ancestor_witnesses", ErrSubLease)
	}
	return nil
}

// checkSubLeaseAttempt enforces NX-5 fail-closed invariants inside checkAttempt
// and VerifyTaskHandoff. When both ParentLease and Envelope are nil, it is a
// no-op preserving 100% v2.4 compatibility.
func checkSubLeaseAttempt(request ClaimRequest, spec ProtocolSpec) error {
	if request.ParentLease == nil && request.Envelope == nil {
		return nil
	}
	if !validSubLeaseStrings(request.ParentLease, request.Envelope) {
		return fmt.Errorf("%w: %w: invalid UTF-8 or NUL byte in sublease", ErrTaskResult, ErrSubLease)
	}
	if request.ParentLease != nil {
		if err := validateParentLeaseRefFields(request.ParentLease, request.GoalID, request.TaskID, request.ProtocolID); err != nil {
			return fmt.Errorf("%w: %w", ErrTaskResult, err)
		}
		// (d) Lineage SoD:
		// workers_lineage (WorkerID ∪ ParentWorkerID ∪ AncestorWorkers)
		//   ∩ (reviewers ∪ deciders ∪ AncestorWitnesses) = ∅
		workersLineage := make(map[string]bool, len(request.ParentLease.AncestorWorkers)+2)
		workersLineage[request.WorkerID] = true
		workersLineage[request.ParentLease.ParentWorkerID] = true
		for _, w := range request.ParentLease.AncestorWorkers {
			workersLineage[w] = true
		}
		reviewersAndDeciders := make(map[string]bool, len(request.ParentLease.AncestorWitnesses)+len(spec.Roles)+len(spec.RequiredWitnesses))
		for _, w := range request.ParentLease.AncestorWitnesses {
			reviewersAndDeciders[w] = true
		}
		for _, rw := range spec.RequiredWitnesses {
			reviewersAndDeciders[rw] = true
		}
		for _, grant := range spec.Roles {
			if hasPermission(grant, PermitWork) {
				workersLineage[grant.Actor] = true
			}
			if hasPermission(grant, PermitReview) || hasPermission(grant, PermitDecide) {
				reviewersAndDeciders[grant.Actor] = true
			}
		}
		for actor := range workersLineage {
			if reviewersAndDeciders[actor] {
				return fmt.Errorf("%w: %w: lineage separation of duties violated for actor %s", ErrTaskResult, ErrSubLease, actor)
			}
		}
	}
	if request.Envelope != nil {
		if err := ValidateAttenuatedEnvelope(request.Envelope, request.ParentLease != nil); err != nil {
			return fmt.Errorf("%w: %w", ErrTaskResult, err)
		}
	}
	return nil
}

func validateSubLeaseCheckpoint(lease TaskLease) error {
	if lease.ParentLease == nil && lease.Envelope == nil {
		return nil
	}
	if !validSubLeaseStrings(lease.ParentLease, lease.Envelope) {
		return ErrCorruptStore
	}
	if lease.ParentLease != nil {
		if err := validateParentLeaseRefFields(lease.ParentLease, lease.GoalID, lease.TaskID, lease.ProtocolID); err != nil {
			return ErrCorruptStore
		}
		workersLineage := make(map[string]bool, len(lease.ParentLease.AncestorWorkers)+2)
		workersLineage[lease.WorkerID] = true
		workersLineage[lease.ParentLease.ParentWorkerID] = true
		for _, w := range lease.ParentLease.AncestorWorkers {
			workersLineage[w] = true
		}
		for _, wit := range lease.ParentLease.AncestorWitnesses {
			if workersLineage[wit] {
				return ErrCorruptStore
			}
		}
	}
	if lease.Envelope != nil {
		if err := ValidateAttenuatedEnvelope(lease.Envelope, lease.ParentLease != nil); err != nil {
			return ErrCorruptStore
		}
	}
	return nil
}

// DeriveParentLeaseRef constructs a canonical ParentLeaseRef from an active
// parent TaskLease and the witness actor IDs reviewing that parent attempt,
// propagating full sorted deduplicated worker and witness ancestor lineage.
func DeriveParentLeaseRef(parent TaskLease, parentWitnesses []string) (*ParentLeaseRef, error) {
	if !protocolHash(parent.GoalID) || !protocolHash(parent.TaskID) ||
		parent.Generation == 0 || !protocolHash(parent.WorkerID) ||
		!protocolHash(parent.ProtocolID) {
		return nil, fmt.Errorf("%w: invalid parent task lease", ErrSubLease)
	}
	workerSet := make(map[string]bool)
	witnessSet := make(map[string]bool)
	if parent.ParentLease != nil {
		if err := validateParentLeaseRefFields(parent.ParentLease, parent.GoalID, parent.TaskID, parent.ProtocolID); err != nil {
			return nil, err
		}
		workerSet[parent.ParentLease.ParentWorkerID] = true
		for _, w := range parent.ParentLease.AncestorWorkers {
			workerSet[w] = true
		}
		for _, wit := range parent.ParentLease.AncestorWitnesses {
			witnessSet[wit] = true
		}
	}
	for _, wit := range parentWitnesses {
		if !protocolHash(wit) {
			return nil, fmt.Errorf("%w: invalid parent witness ID %q", ErrSubLease, wit)
		}
		witnessSet[wit] = true
	}
	if witnessSet[parent.WorkerID] {
		return nil, fmt.Errorf("%w: parent worker %s appears in witness lineage", ErrSubLease, parent.WorkerID)
	}
	for w := range workerSet {
		if witnessSet[w] {
			return nil, fmt.Errorf("%w: ancestor worker %s appears in witness lineage", ErrSubLease, w)
		}
	}

	var ancWorkers []string
	if len(workerSet) > 0 {
		ancWorkers = make([]string, 0, len(workerSet))
		for w := range workerSet {
			ancWorkers = append(ancWorkers, w)
		}
		slices.Sort(ancWorkers)
		if len(ancWorkers) > maxSubLeaseLineage {
			return nil, fmt.Errorf("%w: ancestor_workers exceeds max %d", ErrSubLease, maxSubLeaseLineage)
		}
	}
	var ancWitnesses []string
	if len(witnessSet) > 0 {
		ancWitnesses = make([]string, 0, len(witnessSet))
		for wit := range witnessSet {
			ancWitnesses = append(ancWitnesses, wit)
		}
		slices.Sort(ancWitnesses)
		if len(ancWitnesses) > maxSubLeaseLineage {
			return nil, fmt.Errorf("%w: ancestor_witnesses exceeds max %d", ErrSubLease, maxSubLeaseLineage)
		}
	}
	return &ParentLeaseRef{
		ParentGoalID:      parent.GoalID,
		ParentTaskID:      parent.TaskID,
		ParentGeneration:  parent.Generation,
		ParentWorkerID:    parent.WorkerID,
		ParentProtocolID:  parent.ProtocolID,
		AncestorWorkers:   ancWorkers,
		AncestorWitnesses: ancWitnesses,
	}, nil
}

// NarrowAttenuatedEnvelope derives a monotonically narrowed child
// AttenuatedEnvelope from parent (which may be nil when the parent lease has
// no envelope), populating Parent* fields and advancing CurrentDepth by 1 when
// depth bounding is active, then validating fail-closed.
func NarrowAttenuatedEnvelope(parent *AttenuatedEnvelope, pathPrefixes []string, maxBudgetUnits uint64, maxDepth int) (*AttenuatedEnvelope, error) {
	if maxDepth < 0 {
		return nil, fmt.Errorf("%w: negative max_depth %d", ErrSubLease, maxDepth)
	}
	childPaths, err := canonicalizeSubLeasePaths(pathPrefixes)
	if err != nil {
		return nil, err
	}
	env := &AttenuatedEnvelope{
		PathPrefixes:   childPaths,
		MaxBudgetUnits: maxBudgetUnits,
		MaxDepth:       maxDepth,
	}
	if parent != nil {
		if err := ValidateAttenuatedEnvelope(parent, parent.ParentMaxDepth > 0 || parent.ParentMaxBudgetUnits > 0 || len(parent.ParentPathPrefixes) > 0 || parent.CurrentDepth > 0); err != nil {
			return nil, err
		}
		parentPaths, err := canonicalizeSubLeasePaths(parent.PathPrefixes)
		if err != nil {
			return nil, err
		}
		env.ParentPathPrefixes = parentPaths
		env.ParentMaxBudgetUnits = parent.MaxBudgetUnits
		env.ParentMaxDepth = parent.MaxDepth
		if parent.MaxDepth > 0 {
			env.CurrentDepth = parent.CurrentDepth + 1
		}
	} else if maxDepth > 0 {
		env.ParentMaxDepth = maxDepth
		env.CurrentDepth = 1
	}
	if err := ValidateAttenuatedEnvelope(env, true); err != nil {
		return nil, err
	}
	return env, nil
}

// VerifySubLeaseChain verifies across stores that child truthfully references
// parent, carries parent's complete worker and witness ancestor lineage, and
// monotonically narrows parent's AttenuatedEnvelope without dropping bounds.
func VerifySubLeaseChain(parent, child TaskLease, parentWitnesses []string) error {
	if child.ParentLease == nil {
		return fmt.Errorf("%w: child lease missing parent_lease", ErrSubLease)
	}
	if err := validateParentLeaseRefFields(child.ParentLease, child.GoalID, child.TaskID, child.ProtocolID); err != nil {
		return err
	}
	ref := child.ParentLease
	if ref.ParentGoalID != parent.GoalID || ref.ParentTaskID != parent.TaskID ||
		ref.ParentGeneration != parent.Generation || ref.ParentWorkerID != parent.WorkerID ||
		ref.ParentProtocolID != parent.ProtocolID {
		return fmt.Errorf("%w: child parent_lease does not match parent lease", ErrSubLease)
	}

	childWorkers := make(map[string]bool, len(ref.AncestorWorkers)+2)
	childWorkers[child.WorkerID] = true
	childWorkers[ref.ParentWorkerID] = true
	for _, w := range ref.AncestorWorkers {
		childWorkers[w] = true
	}
	childWitnesses := make(map[string]bool, len(ref.AncestorWitnesses))
	for _, wit := range ref.AncestorWitnesses {
		childWitnesses[wit] = true
	}
	for w := range childWorkers {
		if childWitnesses[w] {
			return fmt.Errorf("%w: worker %s conflicts with ancestor_witnesses", ErrSubLease, w)
		}
	}

	// Ensure child carries every ancestor worker and witness from parent.
	if parent.ParentLease != nil {
		if !childWorkers[parent.ParentLease.ParentWorkerID] {
			return fmt.Errorf("%w: child missing parent's parent_worker_id %s", ErrSubLease, parent.ParentLease.ParentWorkerID)
		}
		for _, w := range parent.ParentLease.AncestorWorkers {
			if !childWorkers[w] {
				return fmt.Errorf("%w: child dropped ancestor worker %s", ErrSubLease, w)
			}
		}
		for _, wit := range parent.ParentLease.AncestorWitnesses {
			if !childWitnesses[wit] {
				return fmt.Errorf("%w: child dropped ancestor witness %s", ErrSubLease, wit)
			}
		}
	}
	for _, wit := range parentWitnesses {
		if !protocolHash(wit) {
			return fmt.Errorf("%w: invalid parent witness ID %q", ErrSubLease, wit)
		}
		if !childWitnesses[wit] {
			return fmt.Errorf("%w: child dropped parent witness %s", ErrSubLease, wit)
		}
	}

	// Verify envelope propagation and monotonic narrowing.
	if parent.Envelope != nil {
		if child.Envelope == nil {
			if len(parent.Envelope.PathPrefixes) > 0 || parent.Envelope.MaxBudgetUnits > 0 || parent.Envelope.MaxDepth > 0 {
				return fmt.Errorf("%w: child dropped parent attenuated_envelope", ErrSubLease)
			}
			return nil
		}
		if err := ValidateAttenuatedEnvelope(child.Envelope, true); err != nil {
			return err
		}
		parentCanon, err := canonicalizeSubLeasePaths(parent.Envelope.PathPrefixes)
		if err != nil {
			return err
		}
		childParentCanon, err := canonicalizeSubLeasePaths(child.Envelope.ParentPathPrefixes)
		if err != nil {
			return err
		}
		slices.Sort(parentCanon)
		slices.Sort(childParentCanon)
		if !slices.Equal(parentCanon, childParentCanon) {
			return fmt.Errorf("%w: child parent_path_prefixes disagrees with parent envelope", ErrSubLease)
		}
		if child.Envelope.ParentMaxBudgetUnits != parent.Envelope.MaxBudgetUnits {
			return fmt.Errorf("%w: child parent_max_budget_units %d disagrees with parent %d", ErrSubLease, child.Envelope.ParentMaxBudgetUnits, parent.Envelope.MaxBudgetUnits)
		}
		if child.Envelope.ParentMaxDepth != parent.Envelope.MaxDepth {
			return fmt.Errorf("%w: child parent_max_depth %d disagrees with parent %d", ErrSubLease, child.Envelope.ParentMaxDepth, parent.Envelope.MaxDepth)
		}
		if parent.Envelope.MaxDepth > 0 && child.Envelope.CurrentDepth != parent.Envelope.CurrentDepth+1 {
			return fmt.Errorf("%w: child current_depth %d must equal parent current_depth+1 (%d)", ErrSubLease, child.Envelope.CurrentDepth, parent.Envelope.CurrentDepth+1)
		}
	} else if child.Envelope != nil {
		if len(child.Envelope.ParentPathPrefixes) > 0 || child.Envelope.ParentMaxBudgetUnits != 0 {
			return fmt.Errorf("%w: child declares parent envelope bounds not present on parent lease", ErrSubLease)
		}
		if err := ValidateAttenuatedEnvelope(child.Envelope, true); err != nil {
			return err
		}
	}
	return nil
}

// TaskLeasesEqual reports deep value equality between two TaskLease values,
// including optional ParentLease and Envelope pointers.
func TaskLeasesEqual(a, b TaskLease) bool {
	return a.GoalID == b.GoalID &&
		a.TaskID == b.TaskID &&
		a.ProtocolID == b.ProtocolID &&
		a.WorkerID == b.WorkerID &&
		a.RequestID == b.RequestID &&
		a.Generation == b.Generation &&
		a.LeaseUntilHeight == b.LeaseUntilHeight &&
		parentLeaseRefsEqual(a.ParentLease, b.ParentLease) &&
		attenuatedEnvelopesEqual(a.Envelope, b.Envelope)
}

func parentLeaseRefsEqual(a, b *ParentLeaseRef) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ParentGoalID == b.ParentGoalID &&
		a.ParentTaskID == b.ParentTaskID &&
		a.ParentGeneration == b.ParentGeneration &&
		a.ParentWorkerID == b.ParentWorkerID &&
		a.ParentProtocolID == b.ParentProtocolID &&
		slices.Equal(a.AncestorWorkers, b.AncestorWorkers) &&
		slices.Equal(a.AncestorWitnesses, b.AncestorWitnesses)
}

func attenuatedEnvelopesEqual(a, b *AttenuatedEnvelope) bool {
	if a == nil || b == nil {
		return a == b
	}
	return slices.Equal(a.PathPrefixes, b.PathPrefixes) &&
		a.MaxBudgetUnits == b.MaxBudgetUnits &&
		a.MaxDepth == b.MaxDepth &&
		a.CurrentDepth == b.CurrentDepth &&
		slices.Equal(a.ParentPathPrefixes, b.ParentPathPrefixes) &&
		a.ParentMaxBudgetUnits == b.ParentMaxBudgetUnits &&
		a.ParentMaxDepth == b.ParentMaxDepth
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
		for _, w := range p.AncestorWorkers {
			if !validUTF8NoNUL(w) {
				return false
			}
		}
		for _, wit := range p.AncestorWitnesses {
			if !validUTF8NoNUL(wit) {
				return false
			}
		}
	}
	if e != nil {
		for _, pp := range e.PathPrefixes {
			if !validUTF8NoNUL(pp) {
				return false
			}
		}
		for _, pp := range e.ParentPathPrefixes {
			if !validUTF8NoNUL(pp) {
				return false
			}
		}
	}
	return true
}
