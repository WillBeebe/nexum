package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/he"
	"github.com/WillBeebe/nexum/v3/nex/internal/accordcore"
	"github.com/WillBeebe/nexum/v3/nex/internal/sodcore"
)

// Domain separators for Nexum v3 R1+R2 integration seams.
const (
	TwoPhaseThresholdAggHashDomain     = "nexum/v3/accord-twophase-threshold/aggregate/v3\x00"
	TwoPhaseThresholdPartialCtxDomain  = "nexum/v3/accord-twophase-threshold/partial-ctx/v3\x00"
	TwoPhaseThresholdPartialSignDomain = "nexum/v3/accord-twophase-threshold/partial-sig/v3\x00"
	TwoPhaseThresholdTallyDigestDomain = "nexum/v3/accord-twophase-threshold/tally/v3\x00"
	ProtocolV3TranscriptDigestDomain   = "nexum/v3/protocol-v3/transcript-digest/v3\x00"
	AnchorObjectIDDomain               = "nexum/v3/authority-log/anchor-id/v3\x00"
)

// --- Bridge 1: CausalSoDGraph <-> ProtocolSpecV3 (SoDValidator hook) ---

// CausalSoDValidator adapts a Blueprint §7.5 CausalSoDGraph to the ProtocolSpecV3
// SoDValidator hook interface so ProtocolSpecV3.Validate(), runtime execution
// (AdmitAction), and pure offline VerifyProtocolV3Transcript enforce Hardened
// Causal Stage-Scoped SoD (ForkRootConvID KV-prefix taint closure, SubLease
// delegator lineage, and Anti-Dissent-to-Seize-Remediation).
type CausalSoDValidator struct {
	graph *CausalSoDGraph
}

// NewCausalSoDValidator returns a SoDValidator adapter backed by graph.
// Passing a nil graph fails closed on all validation and admission calls.
func NewCausalSoDValidator(graph *CausalSoDGraph) *CausalSoDValidator {
	return &CausalSoDValidator{graph: graph}
}

// Graph returns the underlying CausalSoDGraph, or nil.
func (v *CausalSoDValidator) Graph() *CausalSoDGraph {
	if v == nil {
		return nil
	}
	return v.graph
}

func synthesizeSpecStages(bundleStages []StageArtifactEvent, spec ProtocolSpecV3, bumpOnParentDissent bool) ([]StageArtifactEvent, map[string]StageSpec, []string) {
	existingStages := make(map[string]StageArtifactEvent, len(bundleStages)+len(spec.Stages))
	baseStages := make([]StageArtifactEvent, 0, len(bundleStages)+len(spec.Stages))
	for _, st := range bundleStages {
		existingStages[st.StageID] = st
		baseStages = append(baseStages, st)
	}
	specStageByID := make(map[string]StageSpec, len(spec.Stages))
	parentStages := make(map[string][]string, len(spec.Stages))
	for _, st := range spec.Stages {
		specStageByID[st.ID] = st
	}
	for _, tr := range spec.Transitions {
		if !slices.Contains(parentStages[tr.To], tr.From) {
			parentStages[tr.To] = append(parentStages[tr.To], tr.From)
		}
	}
	orderedIDs := specStageTopoOrder(spec)
	for _, sid := range orderedIDs {
		if _, present := existingStages[sid]; present {
			continue
		}
		st := specStageByID[sid]
		parents := slices.Clone(parentStages[sid])
		slices.Sort(parents)
		gen := 1
		hasParentDissent := false
		for _, pid := range parents {
			if pst, ok := existingStages[pid]; ok {
				if pst.Generation > gen {
					gen = pst.Generation
				}
				if len(pst.BlockingDissenters) > 0 {
					hasParentDissent = true
				}
			}
		}
		if bumpOnParentDissent && hasParentDissent {
			gen++
		}
		ev := StageArtifactEvent{
			StageID: st.ID, Generation: gen, ParentStageIDs: parents,
			TaintPropagating: len(st.AllowedWorkers) == 0 && len(parents) > 0,
		}
		existingStages[st.ID] = ev
		baseStages = append(baseStages, ev)
	}
	return baseStages, specStageByID, orderedIDs
}

// PrepareSoD builds an immutable single-compile SoDValidator snapshot bound to
// (v.graph, spec) for repeated ValidateSoD checks across ProtocolSpecV3.Validate()
// and VerifyProtocolV3Transcript() without re-exporting or recompiling per action.
func (v *CausalSoDValidator) PrepareSoD(spec ProtocolSpecV3) SoDValidator {
	if v == nil || v.graph == nil {
		return v
	}
	bundle, err := v.graph.ExportProofBundle()
	if err != nil {
		return &preparedCausalSoDValidator{initErr: err}
	}
	actorByID := make(map[string]ActorIdentity, len(bundle.Actors))
	for _, a := range bundle.Actors {
		actorByID[a.ID] = a
	}
	origHasWorker := make(map[string]bool, len(bundle.Stages))
	for _, st := range bundle.Stages {
		if st.WorkerID != "" {
			origHasWorker[st.StageID] = true
		}
	}
	baseStages, specStageByID, _ := synthesizeSpecStages(bundle.Stages, spec, true)
	baseIdxByID := make(map[string]int, len(baseStages))
	seededStages := make([]StageArtifactEvent, len(baseStages))
	anyRemediation := false
	for i, st := range baseStages {
		baseIdxByID[st.StageID] = i
		seededStages[i] = st
		if st.RemediationAuth != nil || len(st.BlockingDissenters) > 0 {
			anyRemediation = true
		}
	}
	seededWorkerMask := make(map[string]bool, len(spec.Stages))
	for _, st := range spec.Stages {
		idx, ok := baseIdxByID[st.ID]
		if !ok || seededStages[idx].WorkerID != "" || len(st.AllowedWorkers) == 0 {
			continue
		}
		allRegistered := true
		for _, wID := range st.AllowedWorkers {
			if _, ok := actorByID[wID]; !ok {
				allRegistered = false
				break
			}
		}
		if !allRegistered {
			continue
		}
		seeded := cloneStageArtifactEvent(seededStages[idx])
		seeded.WorkerID = st.AllowedWorkers[0]
		for _, extraW := range st.AllowedWorkers[1:] {
			if extraW != seeded.WorkerID && !slices.Contains(seeded.DelegatorChain, extraW) {
				seeded.DelegatorChain = append(seeded.DelegatorChain, extraW)
			}
		}
		seededStages[idx] = seeded
		seededWorkerMask[st.ID] = true
	}
	compiledSeeded, compiledErr := compileCausalSoDInternal(bundle.Actors, seededStages, bundle.Edges, bundle.Policy, false)
	var baseVerifyErr error
	if compiledErr == nil {
		baseVerifyErr = compiledSeeded.verifyAll(false)
	}
	return &preparedCausalSoDValidator{
		bundle: bundle, actorByID: actorByID, spec: spec, specStageByID: specStageByID,
		baseStages: baseStages, seededStages: seededStages, baseIdxByID: baseIdxByID,
		origHasWorker: origHasWorker, seededWorkerMask: seededWorkerMask, anyRemediation: anyRemediation,
		compiledSeeded: compiledSeeded, compiledErr: compiledErr, baseVerifyErr: baseVerifyErr,
		actionCache: make(map[preparedSoDActionKey]error, len(spec.Stages)*4),
	}
}

type preparedSoDActionKey struct {
	stageID string
	actorID string
	role    string
}

type preparedCausalSoDValidator struct {
	initErr          error
	bundle           CausalSoDProofBundle
	actorByID        map[string]ActorIdentity
	spec             ProtocolSpecV3
	specStageByID    map[string]StageSpec
	baseStages       []StageArtifactEvent
	seededStages     []StageArtifactEvent
	baseIdxByID      map[string]int
	origHasWorker    map[string]bool
	seededWorkerMask map[string]bool
	anyRemediation   bool
	compiledSeeded   *compiledCausalSoD
	compiledErr      error
	baseVerifyErr    error

	mu          sync.RWMutex
	actionCache map[preparedSoDActionKey]error
}

func (p *preparedCausalSoDValidator) ValidateSoD(spec ProtocolSpecV3, action SoDAction) error {
	if p.initErr != nil {
		return p.initErr
	}
	normRole, ok := normalizeStageActionRole(action.Role)
	if !ok {
		return newCausalErr(action.StageID, action.ActorID, action.Role, fmt.Sprintf("unknown stage action role %q", action.Role), ErrCausalSoDViolation)
	}
	actor, exists := p.actorByID[action.ActorID]
	if !exists {
		return newCausalErr(action.StageID, action.ActorID, string(normRole), "unregistered actor in CausalSoDGraph", ErrCausalSoDViolation)
	}
	if err := checkActorModelFamilyMatch(action.StageID, actor, action.Role, action.ModelFamily); err != nil {
		return err
	}

	key := preparedSoDActionKey{
		stageID: action.StageID,
		actorID: action.ActorID,
		role:    string(normRole),
	}
	p.mu.RLock()
	if cachedErr, hit := p.actionCache[key]; hit {
		p.mu.RUnlock()
		return cachedErr
	}
	p.mu.RUnlock()

	err := p.evalAction(action, normRole)

	p.mu.Lock()
	p.actionCache[key] = err
	p.mu.Unlock()
	return err
}

func (p *preparedCausalSoDValidator) evalAction(action SoDAction, normRole StageActionRole) error {
	sIdx, exists := p.baseIdxByID[action.StageID]
	if !exists {
		return newCausalErr(action.StageID, action.ActorID, string(normRole), "unknown stage", ErrCausalSoDViolation)
	}

	if !p.anyRemediation && p.compiledErr == nil && p.baseVerifyErr == nil {
		c := p.compiledSeeded
		aIdx := c.actorIdx[action.ActorID]
		st := c.stages[sIdx]
		switch normRole {
		case StageRoleReviewer:
			if err := c.checkActorOverlap(st.StageID, action.ActorID, StageRoleReviewer, sIdx, aIdx); err != nil {
				return err
			}
			if c.policy.RequireCrossFamilyAllStages && !slices.Contains(st.Reviewers, action.ActorID) {
				return c.checkCrossFamilyActor(sIdx, action.ActorID, false)
			}
			return nil
		case StageRoleDecider:
			return c.checkActorOverlap(st.StageID, action.ActorID, StageRoleDecider, sIdx, aIdx)
		case StageRoleWorker:
			if stSpec, ok := p.specStageByID[action.StageID]; ok && !p.origHasWorker[action.StageID] &&
				p.seededWorkerMask[action.StageID] && len(stSpec.AllowedWorkers) == 1 && stSpec.AllowedWorkers[0] == action.ActorID {
				return nil
			}
		}
	}

	stages := make([]StageArtifactEvent, len(p.seededStages))
	for i := range p.seededStages {
		if normRole == StageRoleWorker && i == sIdx && p.seededWorkerMask[action.StageID] {
			stages[i] = cloneStageArtifactEvent(p.baseStages[i])
		} else {
			stages[i] = cloneStageArtifactEvent(p.seededStages[i])
		}
	}
	if stSpec, ok := p.specStageByID[action.StageID]; ok && normRole == StageRoleDecider {
		cur := stages[sIdx]
		if cur.RemediationAuth != nil && len(cur.Reviewers) == 0 && len(stSpec.AllowedWitnesses) > 0 {
			for _, wID := range stSpec.AllowedWitnesses {
				if err := applyStageAction(&stages[sIdx], action.StageID, wID, StageRoleReviewer); err != nil {
					return err
				}
				c, err := compileCausalSoDInternal(p.bundle.Actors, stages, p.bundle.Edges, p.bundle.Policy, false)
				if err != nil {
					return err
				}
				if err := c.verifyAll(false); err != nil {
					return err
				}
			}
		}
	}
	if err := applyStageAction(&stages[sIdx], action.StageID, action.ActorID, normRole); err != nil {
		return err
	}
	c, err := compileCausalSoDInternal(p.bundle.Actors, stages, p.bundle.Edges, p.bundle.Policy, false)
	if err != nil {
		return err
	}
	return c.verifyAll(false)
}

// ValidateSoD evaluates action against an immutable snapshot clone of the
// underlying CausalSoDGraph without mutating live graph state, making it safe
// for repeated or concurrent ProtocolSpecV3.Validate() and pure offline
// VerifyProtocolV3Transcript() calls.
func (v *CausalSoDValidator) ValidateSoD(spec ProtocolSpecV3, action SoDAction) error {
	if v == nil || v.graph == nil {
		return newCausalErr(action.StageID, action.ActorID, action.Role, "nil causal SoD graph", ErrCausalSoDViolation)
	}
	return v.PrepareSoD(spec).ValidateSoD(spec, action)
}

// AdmitAction enforces Blueprint §7.5 Causal Stage-Scoped SoD at runtime and
// commits the admitted role assignment into the live CausalSoDGraph via
// CausalSoDGraph.AdmitStageAction (leaving the graph unmodified on rejection).
func (v *CausalSoDValidator) AdmitAction(spec ProtocolSpecV3, action SoDAction) error {
	if v == nil || v.graph == nil {
		return newCausalErr(action.StageID, action.ActorID, action.Role, "nil causal SoD graph", ErrCausalSoDViolation)
	}
	if spec.ProtocolID != "" && action.ProtocolID != "" && action.ProtocolID != spec.ProtocolID {
		return newCausalErr(action.StageID, action.ActorID, action.Role, "protocol_id mismatch", ErrCausalSoDViolation)
	}
	v.graph.mu.RLock()
	actor, exists := v.graph.actors[action.ActorID]
	v.graph.mu.RUnlock()
	if !exists {
		return newCausalErr(action.StageID, action.ActorID, action.Role, "unregistered actor in CausalSoDGraph", ErrCausalSoDViolation)
	}
	if err := checkActorModelFamilyMatch(action.StageID, actor, action.Role, action.ModelFamily); err != nil {
		return err
	}
	return v.graph.AdmitStageAction(action.StageID, action.ActorID, action.Role)
}

func findSpecStageAndPub(spec ProtocolSpecV3, stageID, actorID string) (*StageSpec, Public, bool) {
	var stSpec *StageSpec
	for i := range spec.Stages {
		if spec.Stages[i].ID == stageID {
			stSpec = &spec.Stages[i]
			break
		}
	}
	for _, p := range spec.Participants {
		if p.ID() == actorID {
			return stSpec, p, true
		}
	}
	return stSpec, Public{}, false
}

// AdmitGradedReview verifies a signed ProtocolSpecV3 GradedReview against spec
// (Ed25519 signature, ChallengeDigest, AllowedWitnesses, ModelFamily) and
// atomically admits the reviewer into the live CausalSoDGraph.
func (v *CausalSoDValidator) AdmitGradedReview(spec ProtocolSpecV3, rev GradedReview) error {
	if v == nil || v.graph == nil {
		return newCausalErr(rev.StageID, rev.ReviewerID, StageRoleReviewer, "nil causal SoD graph", ErrCausalSoDViolation)
	}
	stSpec, rPub, foundPub := findSpecStageAndPub(spec, rev.StageID, rev.ReviewerID)
	targetOK := protocolHash(rev.TargetDigest)
	expectedChallenge, cErr := ComputeReviewChallengeDigest(spec, rev.StageID, rev.TargetDigest)
	res, ferr := sodcore.TryCheckBridgeAdmit(sodcore.BridgeAdmitReq{
		Mode: 0, ProtoMatch: rev.ProtocolID == spec.ProtocolID, StageFound: stSpec != nil,
		ActorAllowed: stSpec == nil || len(stSpec.AllowedWitnesses) == 0 || slices.Contains(stSpec.AllowedWitnesses, rev.ReviewerID),
		PubFound:     foundPub, TargetHashValid: targetOK, ChallengeMatch: targetOK && cErr == nil && rev.ChallengeDigest == expectedChallenge,
	})
	if err := mapSoDCoreErr(res, ferr, rev.StageID, rev.ReviewerID, StageRoleReviewer, ErrProtocolV3Review); err != nil {
		return err
	}
	if err := VerifyGradedReview(rPub, rev); err != nil {
		return err
	}
	policy := spec.ReviewPolicy
	if stSpec.ReviewPolicy != nil {
		policy = *stSpec.ReviewPolicy
	}
	role := StageRoleReviewer
	if !rev.Approve || rev.Severity.IsBlocking(policy) {
		role = StageRoleBlockingDissenter
	}
	return v.AdmitAction(spec, SoDAction{
		ProtocolID: spec.ProtocolID, StageID: rev.StageID, ActorID: rev.ReviewerID, Role: role, ModelFamily: rev.ModelFamily,
	})
}

// AdmitStageReport verifies a signed ProtocolSpecV3 StageReport against spec
// (Ed25519 signature, SpecDigest, AllowedWorkers, ModelFamily) and atomically
// admits the worker into the live CausalSoDGraph.
func (v *CausalSoDValidator) AdmitStageReport(spec ProtocolSpecV3, rep StageReport) error {
	if v == nil || v.graph == nil {
		return newCausalErr(rep.StageID, rep.WorkerID, StageRoleWorker, "nil causal SoD graph", ErrCausalSoDViolation)
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return ErrProtocolV3Spec
	}
	stSpec, wPub, foundPub := findSpecStageAndPub(spec, rep.StageID, rep.WorkerID)
	res, ferr := sodcore.TryCheckBridgeAdmit(sodcore.BridgeAdmitReq{
		Mode: 1, ProtoMatch: rep.ProtocolID == spec.ProtocolID, DigestOk: true, DigestMatch: rep.SpecDigest == specDigest,
		StageFound: stSpec != nil, ActorAllowed: stSpec == nil || len(stSpec.AllowedWorkers) == 0 || slices.Contains(stSpec.AllowedWorkers, rep.WorkerID),
		PubFound: foundPub,
	})
	if err := mapSoDCoreErr(res, ferr, rep.StageID, rep.WorkerID, StageRoleWorker, ErrProtocolV3Transcript); err != nil {
		return err
	}
	if err := VerifyStageReport(wPub, rep); err != nil {
		return err
	}
	return v.AdmitAction(spec, SoDAction{
		ProtocolID: spec.ProtocolID, StageID: rep.StageID, ActorID: rep.WorkerID, Role: StageRoleWorker, ModelFamily: rep.ModelFamily,
	})
}

// AdmitStageTransition verifies a signed ProtocolSpecV3 StageTransitionRecord
// against spec (Ed25519 signature, SpecDigest, AllowedDeciders) and atomically
// admits the decider on FromStage into the live CausalSoDGraph.
func (v *CausalSoDValidator) AdmitStageTransition(spec ProtocolSpecV3, tr StageTransitionRecord) error {
	if v == nil || v.graph == nil {
		return newCausalErr(tr.FromStage, tr.DeciderID, StageRoleDecider, "nil causal SoD graph", ErrCausalSoDViolation)
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return ErrProtocolV3Spec
	}
	fromSpec, dPub, foundPub := findSpecStageAndPub(spec, tr.FromStage, tr.DeciderID)
	res, ferr := sodcore.TryCheckBridgeAdmit(sodcore.BridgeAdmitReq{
		Mode: 2, ProtoMatch: tr.ProtocolID == spec.ProtocolID, DigestOk: true, DigestMatch: tr.SpecDigest == specDigest,
		StageFound: fromSpec != nil, ActorAllowed: fromSpec == nil || len(fromSpec.AllowedDeciders) == 0 || slices.Contains(fromSpec.AllowedDeciders, tr.DeciderID),
		PubFound: foundPub,
	})
	if err := mapSoDCoreErr(res, ferr, tr.FromStage, tr.DeciderID, StageRoleDecider, ErrProtocolV3Transition); err != nil {
		return err
	}
	if err := VerifyStageTransition(dPub, tr); err != nil {
		return err
	}
	return v.AdmitAction(spec, SoDAction{
		ProtocolID: spec.ProtocolID, StageID: tr.FromStage, ActorID: tr.DeciderID, Role: StageRoleDecider,
	})
}

// VerifyTranscriptAndProof runs pure offline VerifyProtocolV3Transcript with v
// attached as spec.SoDValidator, replays every worker, speculative hedger,
// graded review (including blocking dissents under effective GradedReviewPolicy),
// and transition decider from exec into an isolated clone of the CausalSoDGraph,
// and verifies both the replayed transcript graph and the exported proof bundle
// via VerifyCausalSoDProof without mutating live graph state.
func (v *CausalSoDValidator) VerifyTranscriptAndProof(spec ProtocolSpecV3, exec ProtocolV3Transcript) error {
	if v == nil || v.graph == nil {
		return newCausalErr("", "", "", "nil causal SoD graph", ErrCausalSoDViolation)
	}
	specCopy := spec
	specCopy.SoDValidator = v
	if err := VerifyProtocolV3Transcript(specCopy, exec); err != nil {
		return err
	}
	bundle, err := v.graph.ExportProofBundle()
	if err != nil {
		return err
	}
	replay := NewEmptyCausalSoDGraph(bundle.Policy)
	for _, a := range bundle.Actors {
		if err := replay.RegisterActor(a); err != nil {
			return err
		}
	}
	allStages, specStageByID, orderedIDs := synthesizeSpecStages(bundle.Stages, spec, false)
	for _, st := range allStages {
		if err := replay.AddStage(st); err != nil {
			return err
		}
	}
	for _, edge := range bundle.Edges {
		if err := replay.AddSubLeaseEdge(edge); err != nil {
			return err
		}
	}

	execByStage := make(map[string]StageExecution, len(exec.Stages))
	for _, se := range exec.Stages {
		execByStage[se.StageID] = se
	}
	for _, sid := range orderedIDs {
		se, ok := execByStage[sid]
		if !ok {
			continue
		}
		stSpec := specStageByID[sid]
		if se.Report != nil {
			if err := replay.AdmitStageAction(sid, se.Report.WorkerID, StageRoleWorker); err != nil {
				return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}
		if se.Speculative != nil {
			for _, att := range se.Speculative.Attempts {
				if err := replay.AdmitStageAction(sid, att.WorkerID, StageRoleWorker); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
			for _, pr := range se.Speculative.Pruned {
				if err := replay.AdmitStageAction(sid, pr.DeciderID, StageRoleDecider); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
			if se.Speculative.Winner != nil {
				if err := replay.AdmitStageAction(sid, se.Speculative.Winner.DeciderID, StageRoleDecider); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
		}
		policy := spec.ReviewPolicy
		if stSpec.ReviewPolicy != nil {
			policy = *stSpec.ReviewPolicy
		}
		for _, rev := range se.Reviews {
			if !rev.Approve || rev.Severity.IsBlocking(policy) {
				if err := replay.RecordBlockingDissent(sid, rev.ReviewerID); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			} else {
				if err := replay.AdmitStageAction(sid, rev.ReviewerID, StageRoleReviewer); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
		}
	}
	for _, tr := range exec.Transitions {
		if err := replay.AdmitStageAction(tr.FromStage, tr.DeciderID, StageRoleDecider); err != nil {
			return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}

	replayedBundle, err := replay.ExportProofBundle()
	if err != nil {
		return err
	}
	if err := VerifyCausalSoDProof(replayedBundle); err != nil {
		return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
	}
	if len(bundle.Stages) > 0 {
		if err := VerifyCausalSoDProof(bundle); err != nil {
			return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}
	return nil
}

func specStageTopoOrder(spec ProtocolSpecV3) []string {
	adj := make(map[string][]string, len(spec.Stages))
	inDeg := make(map[string]int, len(spec.Stages))
	for _, st := range spec.Stages {
		inDeg[st.ID] = 0
	}
	for _, tr := range spec.Transitions {
		if _, okFrom := inDeg[tr.From]; !okFrom {
			continue
		}
		if _, okTo := inDeg[tr.To]; !okTo {
			continue
		}
		adj[tr.From] = append(adj[tr.From], tr.To)
		inDeg[tr.To]++
	}
	ready := make([]string, 0, len(spec.Stages))
	for _, st := range spec.Stages {
		if inDeg[st.ID] == 0 {
			ready = append(ready, st.ID)
		}
	}
	order := make([]string, 0, len(spec.Stages))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		order = append(order, cur)
		for _, nxt := range adj[cur] {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				ready = append(ready, nxt)
			}
		}
	}
	// Fallback if spec had a cycle (Validate rejects cycles separately).
	if len(order) < len(spec.Stages) {
		seen := make(map[string]bool, len(order))
		for _, id := range order {
			seen[id] = true
		}
		for _, st := range spec.Stages {
			if !seen[st.ID] {
				order = append(order, st.ID)
			}
		}
	}
	return order
}

func checkActorModelFamilyMatch(stageID string, actor ActorIdentity, role, actionFamily string) error {
	af := strings.TrimSpace(actionFamily)
	rf := strings.TrimSpace(actor.ModelFamily)
	if af != "" && rf != "" && !strings.EqualFold(af, rf) {
		return newCausalErr(stageID, actor.ID, role, fmt.Sprintf("action model_family %q conflicts with registered %q", af, rf), ErrCausalSoDViolation)
	}
	return nil
}

// --- Bridge 2: (t,n)-Threshold Paillier <-> TwoPhaseSealedAccord ---

// TwoPhaseThresholdRoleAggregate carries homomorphic ciphertexts for one
// mandatory role requirement on an option in a TwoPhaseSealedAccord.
type TwoPhaseThresholdRoleAggregate struct {
	Role            string `json:"role"`
	ApproveCountCT  []byte `json:"approve_count_ct"`
	ApproveWeightCT []byte `json:"approve_weight_ct"`
}

// TwoPhaseThresholdOptionAggregate carries all homomorphic aggregate ciphertexts
// (counts, weights, and mandatory role sub-tallies) for one frozen option.
type TwoPhaseThresholdOptionAggregate struct {
	OptionID        string                           `json:"option_id"`
	ApproveCountCT  []byte                           `json:"approve_count_ct"`
	ApproveWeightCT []byte                           `json:"approve_weight_ct"`
	DissentCountCT  []byte                           `json:"dissent_count_ct"`
	DissentWeightCT []byte                           `json:"dissent_weight_ct"`
	RoleAggregates  []TwoPhaseThresholdRoleAggregate `json:"role_aggregates,omitempty"`
}

// TwoPhaseThresholdSnapshot commits to the frozen Phase-2 homomorphic aggregates
// bound to SpecDigest and FreezeOptionsCommitment before threshold partial decryptions begin.
type TwoPhaseThresholdSnapshot struct {
	AccordID               string                             `json:"accord_id"`
	SpecDigest             string                             `json:"spec_digest"`
	FreezeCommitmentDigest string                             `json:"freeze_commitment_digest"`
	AggregateDigest        string                             `json:"aggregate_digest"`
	ParticipatingCount     uint64                             `json:"participating_count"`
	ParticipatingWeight    uint64                             `json:"participating_weight"`
	Aggregates             []TwoPhaseThresholdOptionAggregate `json:"aggregates"`
}

// TwoPhaseThresholdRolePartialShare carries one authority's Chaum-Pedersen
// verifiable partial decryptions for a mandatory role slot on an option.
type TwoPhaseThresholdRolePartialShare struct {
	Role               string                   `json:"role"`
	ApproveCountShare  he.ThresholdPartialShare `json:"approve_count_share"`
	ApproveWeightShare he.ThresholdPartialShare `json:"approve_weight_share"`
}

// TwoPhaseThresholdOptionPartialShare carries one authority's verifiable partial
// decryptions for all aggregate slots of one frozen option.
type TwoPhaseThresholdOptionPartialShare struct {
	OptionID           string                              `json:"option_id"`
	ApproveCountShare  he.ThresholdPartialShare            `json:"approve_count_share"`
	ApproveWeightShare he.ThresholdPartialShare            `json:"approve_weight_share"`
	DissentCountShare  he.ThresholdPartialShare            `json:"dissent_count_share"`
	DissentWeightShare he.ThresholdPartialShare            `json:"dissent_weight_share"`
	RoleShares         []TwoPhaseThresholdRolePartialShare `json:"role_shares,omitempty"`
}

// TwoPhaseThresholdPartialDecryption is an Ed25519-signed bundle of one tally
// authority's Chaum-Pedersen partial decryptions over a TwoPhaseThresholdSnapshot.
type TwoPhaseThresholdPartialDecryption struct {
	AccordID               string                                `json:"accord_id"`
	SpecDigest             string                                `json:"spec_digest"`
	FreezeCommitmentDigest string                                `json:"freeze_commitment_digest"`
	AggregateDigest        string                                `json:"aggregate_digest"`
	AuthorityIndex         int                                   `json:"authority_index"`
	AuthorityActor         string                                `json:"authority_actor"`
	CreatedAt              int64                                 `json:"created_at"`
	Options                []TwoPhaseThresholdOptionPartialShare `json:"options"`
	Signature              []byte                                `json:"signature"`
}

// TwoPhaseThresholdRoleResult records the threshold-decrypted role sub-totals.
type TwoPhaseThresholdRoleResult struct {
	Role          string `json:"role"`
	ApproveCount  uint64 `json:"approve_count"`
	ApproveWeight uint64 `json:"approve_weight"`
}

// TwoPhaseThresholdOptionResult records the threshold-decrypted option totals.
type TwoPhaseThresholdOptionResult struct {
	OptionID      string                        `json:"option_id"`
	ApproveCount  uint64                        `json:"approve_count"`
	ApproveWeight uint64                        `json:"approve_weight"`
	DissentCount  uint64                        `json:"dissent_count"`
	DissentWeight uint64                        `json:"dissent_weight"`
	RoleResults   []TwoPhaseThresholdRoleResult `json:"role_results,omitempty"`
}

// TwoPhaseThresholdTallyResult is a zero-secret, offline-verifiable (t,n)-Threshold
// Paillier tally of a TwoPhaseSealedAccord (replacing single-host GMR decryption
// with >= t Ed25519-signed Chaum-Pedersen partial decryptions + Lagrange combination).
type TwoPhaseThresholdTallyResult struct {
	AccordID               string                               `json:"accord_id"`
	SpecDigest             string                               `json:"spec_digest"`
	FreezeCommitmentDigest string                               `json:"freeze_commitment_digest"`
	ThresholdPublicKey     *he.ThresholdPublicKey               `json:"threshold_public_key"`
	Authorities            []ThresholdAuthority                 `json:"authorities"`
	Snapshot               TwoPhaseThresholdSnapshot            `json:"snapshot"`
	PartialDecryptions     []TwoPhaseThresholdPartialDecryption `json:"partial_decryptions"`
	OptionResults          []TwoPhaseThresholdOptionResult      `json:"option_results"`
	OptionTallies          []OptionTally                        `json:"option_tallies"`
	WinningOptionID        string                               `json:"winning_option_id,omitempty"`
	DeadlockReason         DeadlockReason                       `json:"deadlock_reason,omitempty"`
	TalliedAt              int64                                `json:"tallied_at"`
	TallyDigest            string                               `json:"tally_digest"`
}

// TwoPhaseThresholdAccordBundle is the self-contained offline-verifiable proof
// bundle spanning Phase-1 dynamic proposals -> FreezeOptionsCommitment -> Phase-2
// binary NXOR01 CDS94 sealed ballots -> (t,n)-Threshold Paillier tally.
type TwoPhaseThresholdAccordBundle struct {
	Accord         TwoPhaseSealedAccordBundle    `json:"accord"`
	ThresholdTally *TwoPhaseThresholdTallyResult `json:"threshold_tally"`
}

func validateThresholdAuthorityRoster(pk *he.ThresholdPublicKey, authorities []ThresholdAuthority) ([]ThresholdAuthority, error) {
	if pk == nil || pk.Validate() != nil {
		return nil, ErrTwoPhaseSpec
	}
	if res, err := accordcore.TryValidateThresholdRoster(int64(pk.Threshold), int64(pk.Total), toThresholdAuthEntries(authorities)); err != nil || !res.Ok {
		return nil, ErrTwoPhaseSpec
	}
	out := make([]ThresholdAuthority, len(authorities))
	for i, a := range authorities {
		out[i] = ThresholdAuthority{Index: a.Index, Actor: a.Actor, Public: clonePublic(a.Public)}
	}
	slices.SortFunc(out, func(a, b ThresholdAuthority) int { return a.Index - b.Index })
	return out, nil
}

func thresholdRostersEqual(a, b []ThresholdAuthority) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Index != b[i].Index ||
			a[i].Actor != b[i].Actor ||
			!bytes.Equal(a[i].Public.Signing, b[i].Public.Signing) ||
			!bytes.Equal(a[i].Public.Encryption, b[i].Public.Encryption) {
			return false
		}
	}
	return true
}

func findTwoPhaseThresholdAuthority(authorities []ThresholdAuthority, index int) (ThresholdAuthority, bool) {
	for _, a := range authorities {
		if a.Index == index {
			return a, true
		}
	}
	return ThresholdAuthority{}, false
}

func twoPhaseThresholdContextDigest(specDigestHex string, roster []ThresholdAuthority, accordID, freezeDigest, aggDigest, optionID, slot string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(TwoPhaseThresholdPartialCtxDomain))
	writeTwoPhaseLenField(h, []byte(specDigestHex))
	writeTwoPhaseUint64(h, uint64(len(roster)))
	for _, a := range roster {
		writeTwoPhaseUint64(h, uint64(a.Index))
		writeTwoPhaseLenField(h, []byte(a.Actor))
		writeTwoPhaseLenField(h, a.Public.Signing)
		writeTwoPhaseLenField(h, a.Public.Encryption)
	}
	writeTwoPhaseLenField(h, []byte(accordID))
	writeTwoPhaseLenField(h, []byte(freezeDigest))
	writeTwoPhaseLenField(h, []byte(aggDigest))
	writeTwoPhaseLenField(h, []byte(optionID))
	writeTwoPhaseLenField(h, []byte(slot))
	return h.Sum(nil)
}

func computeTwoPhaseThresholdAggregateDigest(snap TwoPhaseThresholdSnapshot) string {
	h := sha256.New()
	_, _ = h.Write([]byte(TwoPhaseThresholdAggHashDomain))
	writeTwoPhaseLenField(h, []byte(snap.AccordID))
	writeTwoPhaseLenField(h, []byte(snap.SpecDigest))
	writeTwoPhaseLenField(h, []byte(snap.FreezeCommitmentDigest))
	var meta [24]byte
	binary.BigEndian.PutUint64(meta[0:8], snap.ParticipatingCount)
	binary.BigEndian.PutUint64(meta[8:16], snap.ParticipatingWeight)
	binary.BigEndian.PutUint64(meta[16:24], uint64(len(snap.Aggregates)))
	_, _ = h.Write(meta[:])
	for _, agg := range snap.Aggregates {
		writeTwoPhaseLenField(h, []byte(agg.OptionID))
		writeTwoPhaseLenField(h, agg.ApproveCountCT)
		writeTwoPhaseLenField(h, agg.ApproveWeightCT)
		writeTwoPhaseLenField(h, agg.DissentCountCT)
		writeTwoPhaseLenField(h, agg.DissentWeightCT)
		var rLen [8]byte
		binary.BigEndian.PutUint64(rLen[:], uint64(len(agg.RoleAggregates)))
		_, _ = h.Write(rLen[:])
		for _, ra := range agg.RoleAggregates {
			writeTwoPhaseLenField(h, []byte(ra.Role))
			writeTwoPhaseLenField(h, ra.ApproveCountCT)
			writeTwoPhaseLenField(h, ra.ApproveWeightCT)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func computeTwoPhaseThresholdSnapshotFromBundle(bundle TwoPhaseSealedAccordBundle, pk *he.ThresholdPublicKey) (TwoPhaseThresholdSnapshot, error) {
	if pk == nil || pk.Validate() != nil {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhaseSpec
	}
	if bundle.Spec.ThresholdPublicKey == nil || len(bundle.Spec.ThresholdAuthorities) == 0 || !bundle.Spec.ThresholdPublicKey.Equal(pk) {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhaseSpec
	}
	specDigestHex, err := bundle.Spec.specDigestHex()
	if err != nil {
		return TwoPhaseThresholdSnapshot{}, err
	}
	if !bytes.Equal(pk.NBytes(), bundle.Spec.PaillierPublicKey) {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhaseSpec
	}
	if bundle.Freeze == nil {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhasePhase
	}
	pub, err := pk.Paillier()
	if err != nil {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhaseSpec
	}
	voters := make(map[string]TwoPhaseVoter, len(bundle.Spec.Voters))
	for _, v := range bundle.Spec.Voters {
		cv := TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: slices.Clone(v.DomainRoles)}
		slices.Sort(cv.DomainRoles)
		voters[v.Actor] = cv
	}
	rawAggs, partCount, partWeight, err := computeTwoPhaseAggregates(bundle.Spec, bundle.Freeze.Options, voters, bundle.Ballots, pub)
	if err != nil {
		return TwoPhaseThresholdSnapshot{}, err
	}
	aggs := make([]TwoPhaseThresholdOptionAggregate, len(rawAggs))
	for i, ra := range rawAggs {
		var roleAggs []TwoPhaseThresholdRoleAggregate
		if len(ra.requiredRoles) > 0 {
			roleAggs = make([]TwoPhaseThresholdRoleAggregate, len(ra.requiredRoles))
			for j, req := range ra.requiredRoles {
				roleAggs[j] = TwoPhaseThresholdRoleAggregate{
					Role:            req.Role,
					ApproveCountCT:  slices.Clone(ra.roleCountCT[req.Role]),
					ApproveWeightCT: slices.Clone(ra.roleWeightCT[req.Role]),
				}
			}
		}
		aggs[i] = TwoPhaseThresholdOptionAggregate{
			OptionID:        ra.optionID,
			ApproveCountCT:  slices.Clone(ra.approveCountCT),
			ApproveWeightCT: slices.Clone(ra.approveWeightCT),
			DissentCountCT:  slices.Clone(ra.dissentCountCT),
			DissentWeightCT: slices.Clone(ra.dissentWeightCT),
			RoleAggregates:  roleAggs,
		}
	}
	snap := TwoPhaseThresholdSnapshot{
		AccordID:               bundle.Spec.AccordID,
		SpecDigest:             specDigestHex,
		FreezeCommitmentDigest: bundle.Freeze.CommitmentDigest,
		ParticipatingCount:     partCount,
		ParticipatingWeight:    partWeight,
		Aggregates:             aggs,
	}
	snap.AggregateDigest = computeTwoPhaseThresholdAggregateDigest(snap)
	return snap, nil
}

// PrepareTwoPhaseThresholdSnapshot computes the homomorphic Phase-2 aggregate
// snapshot for accord using only the public ThresholdPublicKey (zero private key custody).
func PrepareTwoPhaseThresholdSnapshot(accord *TwoPhaseSealedAccord, pk *he.ThresholdPublicKey) (TwoPhaseThresholdSnapshot, error) {
	if accord == nil {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhaseSpec
	}
	if accord.Phase() != TwoPhaseSealedVoting {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhasePhase
	}
	return computeTwoPhaseThresholdSnapshotFromBundle(accord.Bundle(), pk)
}

type twoPhaseThresholdPartialSignPayload struct {
	AccordID               string                                `json:"accord_id"`
	SpecDigest             string                                `json:"spec_digest"`
	FreezeCommitmentDigest string                                `json:"freeze_commitment_digest"`
	AggregateDigest        string                                `json:"aggregate_digest"`
	AuthorityIndex         int                                   `json:"authority_index"`
	AuthorityActor         string                                `json:"authority_actor"`
	CreatedAt              int64                                 `json:"created_at"`
	Options                []TwoPhaseThresholdOptionPartialShare `json:"options"`
}

// ComputeTwoPhaseThresholdPartial computes one authority's Ed25519-signed
// Chaum-Pedersen verifiable partial decryptions over snap using only share,
// binding SpecDigest, the pinned threshold authority roster, and createdAt.
func ComputeTwoPhaseThresholdPartial(
	pk *he.ThresholdPublicKey,
	authorities []ThresholdAuthority,
	snap TwoPhaseThresholdSnapshot,
	authority Identity,
	share *he.ThresholdKeyShare,
	createdAt int64,
) (TwoPhaseThresholdPartialDecryption, error) {
	roster, err := validateThresholdAuthorityRoster(pk, authorities)
	if err != nil {
		return TwoPhaseThresholdPartialDecryption{}, err
	}
	if createdAt <= 0 || !protocolHash(snap.SpecDigest) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseTally
	}
	if share == nil || share.Public == nil || !share.Public.Equal(pk) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseAuthority
	}
	authPub, err := authority.Public()
	if err != nil || len(authority.Signing) != ed25519.PrivateKeySize {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseSignature
	}
	authEntry, ok := findTwoPhaseThresholdAuthority(roster, share.Index)
	if !ok || authEntry.Actor != authPub.ID() || !bytes.Equal(authEntry.Public.Signing, authPub.Signing) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseAuthority
	}
	if snap.AggregateDigest == "" || snap.AggregateDigest != computeTwoPhaseThresholdAggregateDigest(snap) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseTally
	}

	type decryptSlot struct {
		ct  []byte
		ctx []byte
		res he.ThresholdPartialShare
	}
	totalSlots := 0
	for _, agg := range snap.Aggregates {
		totalSlots += 4 + 2*len(agg.RoleAggregates)
	}
	slots := make([]decryptSlot, 0, totalSlots)
	for _, agg := range snap.Aggregates {
		slots = append(slots,
			decryptSlot{ct: agg.ApproveCountCT, ctx: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveCount)},
			decryptSlot{ct: agg.ApproveWeightCT, ctx: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveWeight)},
			decryptSlot{ct: agg.DissentCountCT, ctx: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentCount)},
			decryptSlot{ct: agg.DissentWeightCT, ctx: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentWeight)},
		)
		for _, ra := range agg.RoleAggregates {
			slots = append(slots,
				decryptSlot{ct: ra.ApproveCountCT, ctx: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, "role:"+ra.Role+":count")},
				decryptSlot{ct: ra.ApproveWeightCT, ctx: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, "role:"+ra.Role+":weight")},
			)
		}
	}

	reqs := make([]he.ThresholdPartialRequest, len(slots))
	for i := range slots {
		reqs[i] = he.ThresholdPartialRequest{
			Ciphertext:    slots[i].ct,
			ContextDigest: slots[i].ctx,
		}
	}
	batchShares, err := share.PartialDecryptBatch(reqs)
	if err != nil {
		return TwoPhaseThresholdPartialDecryption{}, ErrThresholdPartialProof
	}
	for i, ps := range batchShares {
		slots[i].res = *ps
	}

	optShares := make([]TwoPhaseThresholdOptionPartialShare, len(snap.Aggregates))
	pos := 0
	for i, agg := range snap.Aggregates {
		os := TwoPhaseThresholdOptionPartialShare{
			OptionID:           agg.OptionID,
			ApproveCountShare:  slots[pos].res,
			ApproveWeightShare: slots[pos+1].res,
			DissentCountShare:  slots[pos+2].res,
			DissentWeightShare: slots[pos+3].res,
		}
		pos += 4
		if len(agg.RoleAggregates) > 0 {
			os.RoleShares = make([]TwoPhaseThresholdRolePartialShare, len(agg.RoleAggregates))
			for j, ra := range agg.RoleAggregates {
				os.RoleShares[j] = TwoPhaseThresholdRolePartialShare{
					Role:               ra.Role,
					ApproveCountShare:  slots[pos].res,
					ApproveWeightShare: slots[pos+1].res,
				}
				pos += 2
			}
		}
		optShares[i] = os
	}

	sig, err := twoPhaseSign(authority, TwoPhaseThresholdPartialSignDomain, twoPhaseThresholdPartialSignPayload{
		AccordID:               snap.AccordID,
		SpecDigest:             snap.SpecDigest,
		FreezeCommitmentDigest: snap.FreezeCommitmentDigest,
		AggregateDigest:        snap.AggregateDigest,
		AuthorityIndex:         share.Index,
		AuthorityActor:         authEntry.Actor,
		CreatedAt:              createdAt,
		Options:                optShares,
	})
	if err != nil {
		return TwoPhaseThresholdPartialDecryption{}, err
	}
	return TwoPhaseThresholdPartialDecryption{
		AccordID:               snap.AccordID,
		SpecDigest:             snap.SpecDigest,
		FreezeCommitmentDigest: snap.FreezeCommitmentDigest,
		AggregateDigest:        snap.AggregateDigest,
		AuthorityIndex:         share.Index,
		AuthorityActor:         authEntry.Actor,
		CreatedAt:              createdAt,
		Options:                optShares,
		Signature:              sig,
	}, nil
}

// VerifyTwoPhaseThresholdPartial performs pure offline verification of one
// authority's Ed25519 signature and every Chaum-Pedersen ZK proof over snap.
func VerifyTwoPhaseThresholdPartial(
	pk *he.ThresholdPublicKey,
	authorities []ThresholdAuthority,
	snap TwoPhaseThresholdSnapshot,
	partial TwoPhaseThresholdPartialDecryption,
) error {
	roster, err := validateThresholdAuthorityRoster(pk, authorities)
	if err != nil {
		return err
	}
	return verifyTwoPhaseThresholdPartialValidated(pk, roster, snap, partial)
}

func verifyTwoPhaseThresholdPartialValidated(
	pk *he.ThresholdPublicKey,
	roster []ThresholdAuthority,
	snap TwoPhaseThresholdSnapshot,
	partial TwoPhaseThresholdPartialDecryption,
) error {
	authEntry, ok := findTwoPhaseThresholdAuthority(roster, partial.AuthorityIndex)
	expOpts := make([]string, len(snap.Aggregates))
	for i, agg := range snap.Aggregates {
		expOpts[i] = agg.OptionID
	}
	if res, err := accordcore.TryCheckThresholdPartialMeta(accordcore.ThresholdPartialMetaReq{
		IsTwoPhase: true, ExpectedAccordId: snap.AccordID, GotAccordId: partial.AccordID,
		ExpectedSpecDigest: snap.SpecDigest, GotSpecDigest: partial.SpecDigest,
		ExpectedFreezeDigest: snap.FreezeCommitmentDigest, GotFreezeDigest: partial.FreezeCommitmentDigest,
		ExpectedAggDigest: snap.AggregateDigest, GotAggDigest: partial.AggregateDigest,
		CreatedAt: partial.CreatedAt, AuthorityFound: ok, ExpectedActor: authEntry.Actor, GotActor: partial.AuthorityActor,
		ExpectedOptions: expOpts, GotOptions: expOpts, RoleCountsMatch: true, AllShareIndicesMatch: true,
	}); err != nil {
		return ErrTwoPhaseFreezeMismatch
	} else if !res.Ok {
		return mapAccordCoreErr(res.Code, true, false, nil)
	}
	if err := twoPhaseVerify(authEntry.Public, TwoPhaseThresholdPartialSignDomain, twoPhaseThresholdPartialSignPayload{
		AccordID: partial.AccordID, SpecDigest: partial.SpecDigest, FreezeCommitmentDigest: partial.FreezeCommitmentDigest,
		AggregateDigest: partial.AggregateDigest, AuthorityIndex: partial.AuthorityIndex, AuthorityActor: partial.AuthorityActor,
		CreatedAt: partial.CreatedAt, Options: partial.Options,
	}, partial.Signature); err != nil {
		return err
	}
	gotOpts := make([]string, len(partial.Options))
	roleMatch, idxMatch := len(partial.Options) == len(snap.Aggregates), true
	for i, os := range partial.Options {
		gotOpts[i] = os.OptionID
		if i < len(snap.Aggregates) {
			agg := snap.Aggregates[i]
			if len(os.RoleShares) != len(agg.RoleAggregates) {
				roleMatch = false
			}
			if os.ApproveCountShare.Index != partial.AuthorityIndex || os.ApproveWeightShare.Index != partial.AuthorityIndex ||
				os.DissentCountShare.Index != partial.AuthorityIndex || os.DissentWeightShare.Index != partial.AuthorityIndex {
				idxMatch = false
			}
			for j := 0; j < len(os.RoleShares) && j < len(agg.RoleAggregates); j++ {
				rs := os.RoleShares[j]
				if rs.Role != agg.RoleAggregates[j].Role {
					roleMatch = false
				}
				if rs.ApproveCountShare.Index != partial.AuthorityIndex || rs.ApproveWeightShare.Index != partial.AuthorityIndex {
					idxMatch = false
				}
			}
		}
	}
	if res, err := accordcore.TryCheckThresholdPartialMeta(accordcore.ThresholdPartialMetaReq{
		IsTwoPhase: true, ExpectedAccordId: snap.AccordID, GotAccordId: partial.AccordID,
		ExpectedSpecDigest: snap.SpecDigest, GotSpecDigest: partial.SpecDigest,
		ExpectedFreezeDigest: snap.FreezeCommitmentDigest, GotFreezeDigest: partial.FreezeCommitmentDigest,
		ExpectedAggDigest: snap.AggregateDigest, GotAggDigest: partial.AggregateDigest,
		CreatedAt: partial.CreatedAt, AuthorityFound: true, ExpectedActor: authEntry.Actor, GotActor: partial.AuthorityActor,
		ExpectedOptions: expOpts, GotOptions: gotOpts, RoleCountsMatch: roleMatch, AllShareIndicesMatch: idxMatch,
	}); err != nil || !res.Ok {
		return ErrThresholdPartialProof
	}

	type shareCheck struct {
		ct    []byte
		share he.ThresholdPartialShare
		ctx   []byte
	}
	checks := make([]shareCheck, 0, len(snap.Aggregates)*4)
	for i, agg := range snap.Aggregates {
		os := partial.Options[i]
		checks = append(checks,
			shareCheck{agg.ApproveCountCT, os.ApproveCountShare, twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveCount)},
			shareCheck{agg.ApproveWeightCT, os.ApproveWeightShare, twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveWeight)},
			shareCheck{agg.DissentCountCT, os.DissentCountShare, twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentCount)},
			shareCheck{agg.DissentWeightCT, os.DissentWeightShare, twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentWeight)},
		)
		for j, ra := range agg.RoleAggregates {
			rs := os.RoleShares[j]
			checks = append(checks,
				shareCheck{ra.ApproveCountCT, rs.ApproveCountShare, twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, "role:"+ra.Role+":count")},
				shareCheck{ra.ApproveWeightCT, rs.ApproveWeightShare, twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, "role:"+ra.Role+":weight")},
			)
		}
	}

	return runParallelOrdered(len(checks), 0, func(idx int) error {
		chk := checks[idx]
		if err := he.VerifyPartialDecryption(pk, chk.ct, chk.share, chk.ctx); err != nil {
			return ErrThresholdPartialProof
		}
		return nil
	})
}

func combineTwoPhaseThresholdResults(
	pk *he.ThresholdPublicKey,
	roster []ThresholdAuthority,
	snap TwoPhaseThresholdSnapshot,
	partials []TwoPhaseThresholdPartialDecryption,
) ([]TwoPhaseThresholdOptionResult, SealedTallyProof, error) {
	return combineTwoPhaseThresholdResultsVerified(pk, roster, snap, partials, false)
}

func combineTwoPhaseThresholdResultsVerified(
	pk *he.ThresholdPublicKey,
	roster []ThresholdAuthority,
	snap TwoPhaseThresholdSnapshot,
	partials []TwoPhaseThresholdPartialDecryption,
	alreadyVerified bool,
) ([]TwoPhaseThresholdOptionResult, SealedTallyProof, error) {
	if len(partials) < pk.Threshold {
		return nil, SealedTallyProof{}, ErrThresholdQuorum
	}
	totalJobs := 0
	for _, agg := range snap.Aggregates {
		totalJobs += 4 + len(agg.RoleAggregates)*2
	}
	reqs := make([]he.ThresholdCombineRequest, 0, totalJobs)
	for i, agg := range snap.Aggregates {
		acShares := make([]he.ThresholdPartialShare, len(partials))
		awShares := make([]he.ThresholdPartialShare, len(partials))
		dcShares := make([]he.ThresholdPartialShare, len(partials))
		dwShares := make([]he.ThresholdPartialShare, len(partials))
		for j, p := range partials {
			acShares[j] = p.Options[i].ApproveCountShare
			awShares[j] = p.Options[i].ApproveWeightShare
			dcShares[j] = p.Options[i].DissentCountShare
			dwShares[j] = p.Options[i].DissentWeightShare
		}
		reqs = append(reqs,
			he.ThresholdCombineRequest{Ciphertext: agg.ApproveCountCT, Partials: acShares, ContextDigest: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveCount)},
			he.ThresholdCombineRequest{Ciphertext: agg.ApproveWeightCT, Partials: awShares, ContextDigest: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotApproveWeight)},
			he.ThresholdCombineRequest{Ciphertext: agg.DissentCountCT, Partials: dcShares, ContextDigest: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentCount)},
			he.ThresholdCombineRequest{Ciphertext: agg.DissentWeightCT, Partials: dwShares, ContextDigest: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, thresholdSlotDissentWeight)},
		)
		for rIdx, ra := range agg.RoleAggregates {
			rcShares := make([]he.ThresholdPartialShare, len(partials))
			rwShares := make([]he.ThresholdPartialShare, len(partials))
			for j, p := range partials {
				rcShares[j] = p.Options[i].RoleShares[rIdx].ApproveCountShare
				rwShares[j] = p.Options[i].RoleShares[rIdx].ApproveWeightShare
			}
			reqs = append(reqs,
				he.ThresholdCombineRequest{Ciphertext: ra.ApproveCountCT, Partials: rcShares, ContextDigest: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, "role:"+ra.Role+":count")},
				he.ThresholdCombineRequest{Ciphertext: ra.ApproveWeightCT, Partials: rwShares, ContextDigest: twoPhaseThresholdContextDigest(snap.SpecDigest, roster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, agg.OptionID, "role:"+ra.Role+":weight")},
			)
		}
	}

	vals, err := he.CombinePartialDecryptionsBatch(pk, reqs, alreadyVerified)
	if err != nil {
		return nil, SealedTallyProof{}, ErrTwoPhaseTally
	}
	uVals := make([]uint64, len(vals))
	for i, v := range vals {
		if v == nil || !v.IsUint64() {
			return nil, SealedTallyProof{}, ErrTwoPhaseTally
		}
		uVals[i] = v.Uint64()
	}

	results := make([]TwoPhaseThresholdOptionResult, len(snap.Aggregates))
	proofOpts := make([]SealedOptionTallyProof, len(snap.Aggregates))
	pos := 0
	for i, agg := range snap.Aggregates {
		appCnt, appWt, disCnt, disWt := uVals[pos], uVals[pos+1], uVals[pos+2], uVals[pos+3]
		pos += 4
		var roleRes []TwoPhaseThresholdRoleResult
		var roleProofs []SealedRoleTallyProof
		roleBounds := make([]accordcore.RoleTallyBoundEntry, len(agg.RoleAggregates))
		if len(agg.RoleAggregates) > 0 {
			roleRes = make([]TwoPhaseThresholdRoleResult, len(agg.RoleAggregates))
			roleProofs = make([]SealedRoleTallyProof, len(agg.RoleAggregates))
			for rIdx, ra := range agg.RoleAggregates {
				rcVal, rwVal := uVals[pos], uVals[pos+1]
				pos += 2
				roleBounds[rIdx] = accordcore.RoleTallyBoundEntry{ExpectedRole: ra.Role, GotRole: ra.Role, ApproveCount: rcVal, ApproveWeight: rwVal}
				roleRes[rIdx] = TwoPhaseThresholdRoleResult{Role: ra.Role, ApproveCount: rcVal, ApproveWeight: rwVal}
				roleProofs[rIdx] = SealedRoleTallyProof{Role: ra.Role, ApproveCount: rcVal, ApproveWeight: rwVal}
			}
		}
		if bRes, bErr := accordcore.TryCheckSealedTallyOptionBounds(accordcore.TallyBoundsReq{
			ExpectedOptionId: agg.OptionID, GotOptionId: agg.OptionID, PartCount: snap.ParticipatingCount, PartWeight: snap.ParticipatingWeight,
			ApproveCount: appCnt, ApproveWeight: appWt, DissentCount: disCnt, DissentWeight: disWt, RoleTallies: roleBounds,
		}); bErr != nil || !bRes.Ok {
			return nil, SealedTallyProof{}, ErrTwoPhaseTally
		}
		results[i] = TwoPhaseThresholdOptionResult{OptionID: agg.OptionID, ApproveCount: appCnt, ApproveWeight: appWt, DissentCount: disCnt, DissentWeight: disWt, RoleResults: roleRes}
		proofOpts[i] = SealedOptionTallyProof{OptionID: agg.OptionID, ApproveCount: appCnt, ApproveWeight: appWt, DissentCount: disCnt, DissentWeight: disWt, RoleTallies: roleProofs}
	}

	return results, SealedTallyProof{Options: proofOpts}, nil
}

func computeTwoPhaseThresholdTallyDigest(tr TwoPhaseThresholdTallyResult) (string, error) {
	payload := struct {
		AccordID               string                               `json:"accord_id"`
		SpecDigest             string                               `json:"spec_digest"`
		FreezeCommitmentDigest string                               `json:"freeze_commitment_digest"`
		ThresholdPublicKey     *he.ThresholdPublicKey               `json:"threshold_public_key"`
		Authorities            []ThresholdAuthority                 `json:"authorities"`
		Snapshot               TwoPhaseThresholdSnapshot            `json:"snapshot"`
		PartialDecryptions     []TwoPhaseThresholdPartialDecryption `json:"partial_decryptions"`
		OptionResults          []TwoPhaseThresholdOptionResult      `json:"option_results"`
		OptionTallies          []OptionTally                        `json:"option_tallies"`
		WinningOptionID        string                               `json:"winning_option_id,omitempty"`
		DeadlockReason         DeadlockReason                       `json:"deadlock_reason,omitempty"`
		TalliedAt              int64                                `json:"tallied_at"`
	}{
		AccordID:               tr.AccordID,
		SpecDigest:             tr.SpecDigest,
		FreezeCommitmentDigest: tr.FreezeCommitmentDigest,
		ThresholdPublicKey:     tr.ThresholdPublicKey,
		Authorities:            tr.Authorities,
		Snapshot:               tr.Snapshot,
		PartialDecryptions:     tr.PartialDecryptions,
		OptionResults:          tr.OptionResults,
		OptionTallies:          tr.OptionTallies,
		WinningOptionID:        tr.WinningOptionID,
		DeadlockReason:         tr.DeadlockReason,
		TalliedAt:              tr.TalliedAt,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(TwoPhaseThresholdTallyDigestDomain))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FinalizeTwoPhaseThresholdTally verifies >= t Ed25519-signed Chaum-Pedersen
// partial decryptions over accord's frozen Phase-2 ballots against the
// ThresholdPublicKey and ThresholdAuthorities pinned in accord's Spec,
// reconstructs the plaintext totals via Lagrange interpolation with zero
// single-host private key custody, derives TalliedAt deterministically as
// max(p.CreatedAt) across the verified signed partials (rejecting any non-zero
// caller-supplied timestamp that diverges), evaluates OptionGuards/thresholds/
// tie-breaks, atomically transitions accord to TwoPhaseTallied, and returns an
// offline-verifiable bundle.
func FinalizeTwoPhaseThresholdTally(
	accord *TwoPhaseSealedAccord,
	pk *he.ThresholdPublicKey,
	authorities []ThresholdAuthority,
	partials []TwoPhaseThresholdPartialDecryption,
	talliedAt int64,
) (TwoPhaseThresholdAccordBundle, error) {
	if accord == nil {
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhaseSpec
	}
	roster, err := validateThresholdAuthorityRoster(pk, authorities)
	if err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}

	accord.mu.Lock()
	if accord.phase != TwoPhaseSealedVoting || accord.freeze == nil {
		accord.mu.Unlock()
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhasePhase
	}
	accord.mu.Unlock()

	accordBundle := accord.Bundle()
	if accordBundle.Spec.ThresholdPublicKey == nil || len(accordBundle.Spec.ThresholdAuthorities) == 0 {
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhaseSpec
	}
	specRoster, err := validateThresholdAuthorityRoster(accordBundle.Spec.ThresholdPublicKey, accordBundle.Spec.ThresholdAuthorities)
	if err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}
	if !accordBundle.Spec.ThresholdPublicKey.Equal(pk) || !thresholdRostersEqual(roster, specRoster) {
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhaseSpec
	}

	initialBallots := len(accordBundle.Ballots)
	initialAttests := len(accordBundle.Attests)
	if accordBundle.Freeze == nil {
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhaseTally
	}
	var maxBallotCastAt int64
	for _, b := range accordBundle.Ballots {
		if b.CastAt > maxBallotCastAt {
			maxBallotCastAt = b.CastAt
		}
	}

	snap, err := computeTwoPhaseThresholdSnapshotFromBundle(accordBundle, pk)
	if err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}

	sortedPartials := make([]TwoPhaseThresholdPartialDecryption, len(partials))
	for i, p := range partials {
		sortedPartials[i] = cloneTwoPhaseThresholdPartial(p)
	}
	slices.SortFunc(sortedPartials, func(a, b TwoPhaseThresholdPartialDecryption) int {
		if a.AuthorityIndex < b.AuthorityIndex {
			return -1
		}
		if a.AuthorityIndex > b.AuthorityIndex {
			return 1
		}
		return 0
	})

	pMeta := make([]accordcore.PartialMetaEntry, len(sortedPartials))
	for i, p := range sortedPartials {
		pMeta[i] = accordcore.PartialMetaEntry{AuthorityIndex: int64(p.AuthorityIndex), AuthorityActor: p.AuthorityActor, CreatedAt: p.CreatedAt}
	}
	qRes, qErr := accordcore.TryCheckThresholdPartialsQuorum(accordcore.ThresholdPartialsCheckReq{
		Threshold: int64(pk.Threshold), CheckTimestamps: true,
		FreezeTs: accordBundle.Freeze.FreezeTimestamp, MaxBallotCastAt: maxBallotCastAt,
		ExpectedTalliedAt: talliedAt, Partials: pMeta,
	})
	if qErr != nil {
		return TwoPhaseThresholdAccordBundle{}, ErrThresholdDuplicateShare
	}
	if !qRes.Ok {
		return TwoPhaseThresholdAccordBundle{}, mapAccordCoreErr(qRes.Code, true, false, nil)
	}
	effectiveTalliedAt := qRes.MaxPartialAt
	accord.mu.Lock()
	sodCtx := accord.sodCtx
	accord.mu.Unlock()
	if _, err := verifyTwoPhaseThresholdAccordPreTally(accordBundle, pk, roster, effectiveTalliedAt, sodCtx); err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}
	if err := runParallelOrdered(len(sortedPartials), 0, func(idx int) error {
		return verifyTwoPhaseThresholdPartialValidated(pk, roster, snap, sortedPartials[idx])
	}); err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}

	optResults, synthProof, err := combineTwoPhaseThresholdResultsVerified(pk, roster, snap, sortedPartials, true)
	if err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}

	accord.mu.Lock()
	if accord.phase != TwoPhaseSealedVoting || len(accord.ballots) != initialBallots || len(accord.attests) != initialAttests {
		accord.mu.Unlock()
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhasePhase
	}
	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(accord.govFacts))
	for _, gf := range accord.govFacts {
		govFactsSlice = append(govFactsSlice, gf)
	}
	factSet, fErr := NewGovernanceEvidenceSet(accord.spec.evidenceScope(), govFactsSlice...)
	if fErr != nil {
		accord.mu.Unlock()
		return TwoPhaseThresholdAccordBundle{}, fErr
	}
	tallies, winnerID, deadlock := evaluateTwoPhaseOutcome(accord.spec, accord.freeze.Options, synthProof, snap.ParticipatingCount, snap.ParticipatingWeight, factSet)
	accord.mu.Unlock()

	tr := TwoPhaseThresholdTallyResult{
		AccordID:               accordBundle.Spec.AccordID,
		SpecDigest:             snap.SpecDigest,
		FreezeCommitmentDigest: accordBundle.Freeze.CommitmentDigest,
		ThresholdPublicKey:     pk.Clone(),
		Authorities:            roster,
		Snapshot:               snap,
		PartialDecryptions:     sortedPartials,
		OptionResults:          optResults,
		OptionTallies:          tallies,
		WinningOptionID:        winnerID,
		DeadlockReason:         deadlock,
		TalliedAt:              effectiveTalliedAt,
	}
	digest, err := computeTwoPhaseThresholdTallyDigest(tr)
	if err != nil {
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhaseTally
	}
	tr.TallyDigest = digest

	out := TwoPhaseThresholdAccordBundle{
		Accord:         accordBundle,
		ThresholdTally: &tr,
	}

	accord.mu.Lock()
	if accord.phase != TwoPhaseSealedVoting || len(accord.ballots) != initialBallots || len(accord.attests) != initialAttests {
		accord.mu.Unlock()
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhasePhase
	}
	accord.phase = TwoPhaseTallied
	accord.mu.Unlock()

	return out, nil
}

type verifiedTwoPhasePreTally struct {
	spec            TwoPhaseSealedAccordSpec
	specDigestHex   string
	roster          []ThresholdAuthority
	freeze          FreezeOptionsCommitment
	facts           []VerifiedEvidenceFact
	factSet         *GovernanceEvidenceSet
	maxBallotCastAt int64
}

func verifyTwoPhaseThresholdAccordPreTally(accordBundle TwoPhaseSealedAccordBundle, pk *he.ThresholdPublicKey, authorities []ThresholdAuthority, talliedAt int64, sodCtx TrustedSoDContextV3) (verifiedTwoPhasePreTally, error) {
	spec := accordBundle.Spec
	specDigest, err := spec.SpecDigest()
	if err != nil {
		return verifiedTwoPhasePreTally{}, err
	}
	if spec.ThresholdPublicKey == nil || len(spec.ThresholdAuthorities) == 0 {
		return verifiedTwoPhasePreTally{}, ErrTwoPhaseSpec
	}
	specRoster, err := validateThresholdAuthorityRoster(spec.ThresholdPublicKey, spec.ThresholdAuthorities)
	if err != nil {
		return verifiedTwoPhasePreTally{}, err
	}
	roster, err := validateThresholdAuthorityRoster(pk, authorities)
	if err != nil {
		return verifiedTwoPhasePreTally{}, err
	}
	if !spec.ThresholdPublicKey.Equal(pk) || !thresholdRostersEqual(authorities, specRoster) || !thresholdRostersEqual(roster, specRoster) || !bytes.Equal(pk.NBytes(), spec.PaillierPublicKey) {
		return verifiedTwoPhasePreTally{}, ErrTwoPhaseSpec
	}
	pub, err := pk.Paillier()
	if err != nil {
		return verifiedTwoPhasePreTally{}, ErrTwoPhaseSpec
	}
	rep, err := replayTwoPhasePreTally(accordBundle, specDigest, pub, false, true, talliedAt, sodCtx)
	if err != nil {
		return verifiedTwoPhasePreTally{}, err
	}
	return verifiedTwoPhasePreTally{
		spec: spec, specDigestHex: rep.specDigestHex, roster: roster,
		freeze: rep.freeze, facts: rep.facts, factSet: rep.factSet, maxBallotCastAt: rep.maxBallotCastAt,
	}, nil
}

// VerifyTwoPhaseThresholdAccord is a pure public-key offline verifier for a
// TwoPhaseThresholdAccordBundle: it validates Spec.SpecDigest() (requiring
// pinned ThresholdPublicKey & ThresholdAuthorities), replays Phase-1 proposals,
// upstream evidence attestations, FreezeOptionsCommitment (rejecting
// post-freeze tampering), Phase-2 binary NXOR01 CDS94 sealed ballots, Feldman
// commitments on ThresholdPublicKey, homomorphic aggregate recomputation, >= t
// Ed25519-signed Chaum-Pedersen partial decryptions bound to SpecDigest and the
// pinned authority roster, deterministic TalliedAt == max(partial.CreatedAt),
// Lagrange plaintext recovery, OptionGuards, mandatory roles, deterministic
// winner/deadlock selection, and TallyDigest.
func VerifyTwoPhaseThresholdAccord(bundle TwoPhaseThresholdAccordBundle) error {
	_, _, err := verifyTwoPhaseThresholdAccordWithFacts(bundle, TrustedSoDContextV3{})
	return err
}

// VerifyTwoPhaseThresholdAccordWithContext verifies bundle offline with explicit
// trusted SoD policy context for native V3 evidence attestations.
func VerifyTwoPhaseThresholdAccordWithContext(bundle TwoPhaseThresholdAccordBundle, sodCtx TrustedSoDContextV3) error {
	_, _, err := verifyTwoPhaseThresholdAccordWithFacts(bundle, sodCtx)
	return err
}

func verifyTwoPhaseThresholdAccordWithFacts(bundle TwoPhaseThresholdAccordBundle, sodCtx TrustedSoDContextV3) ([]VerifiedEvidenceFact, *GovernanceEvidenceSet, error) {
	if bundle.ThresholdTally == nil || bundle.Accord.Tally != nil {
		return nil, nil, ErrTwoPhaseTally
	}
	tr := *bundle.ThresholdTally
	pre, err := verifyTwoPhaseThresholdAccordPreTally(bundle.Accord, tr.ThresholdPublicKey, tr.Authorities, tr.TalliedAt, sodCtx)
	if err != nil {
		return nil, nil, err
	}
	spec := pre.spec
	specDigestHex := pre.specDigestHex
	roster := pre.roster
	freeze := pre.freeze
	factSet := pre.factSet
	maxBallotCastAt := pre.maxBallotCastAt

	// 5. Recompute homomorphic aggregate snapshot and verify exact equality.
	if tr.AccordID != spec.AccordID || tr.SpecDigest != specDigestHex || tr.FreezeCommitmentDigest != freeze.CommitmentDigest ||
		tr.TalliedAt <= 0 || tr.TalliedAt < freeze.FreezeTimestamp {
		return nil, nil, ErrTwoPhaseTally
	}
	wantSnap, err := computeTwoPhaseThresholdSnapshotFromBundle(bundle.Accord, tr.ThresholdPublicKey)
	if err != nil {
		return nil, nil, err
	}
	rawWantSnap, err1 := json.Marshal(wantSnap)
	rawGotSnap, err2 := json.Marshal(tr.Snapshot)
	if err1 != nil || err2 != nil || !bytes.Equal(rawWantSnap, rawGotSnap) {
		return nil, nil, ErrTwoPhaseTally
	}

	// 6. Verify >= t distinct canonically-ordered Ed25519-signed Chaum-Pedersen partial decryptions
	//    and enforce deterministic unforgeable TalliedAt == max(partial.CreatedAt).
	pMeta := make([]accordcore.PartialMetaEntry, len(tr.PartialDecryptions))
	for i, p := range tr.PartialDecryptions {
		pMeta[i] = accordcore.PartialMetaEntry{AuthorityIndex: int64(p.AuthorityIndex), AuthorityActor: p.AuthorityActor, CreatedAt: p.CreatedAt}
	}
	if qRes, qErr := accordcore.TryCheckThresholdPartialsQuorum(accordcore.ThresholdPartialsCheckReq{
		Threshold: int64(tr.ThresholdPublicKey.Threshold), RequireSorted: true, CheckTimestamps: true,
		FreezeTs: freeze.FreezeTimestamp, MaxBallotCastAt: maxBallotCastAt,
		ExpectedTalliedAt: tr.TalliedAt, RequireExactTalliedAt: true, Partials: pMeta,
	}); qErr != nil {
		return nil, nil, ErrThresholdDuplicateShare
	} else if !qRes.Ok {
		return nil, nil, mapAccordCoreErr(qRes.Code, true, false, nil)
	}
	if err := runParallelOrdered(len(tr.PartialDecryptions), 0, func(idx int) error {
		return verifyTwoPhaseThresholdPartialValidated(tr.ThresholdPublicKey, roster, wantSnap, tr.PartialDecryptions[idx])
	}); err != nil {
		return nil, nil, err
	}

	// 7. Reconstruct plaintext totals via Lagrange interpolation and verify outcome + TallyDigest.
	wantResults, synthProof, err := combineTwoPhaseThresholdResultsVerified(tr.ThresholdPublicKey, roster, wantSnap, tr.PartialDecryptions, true)
	if err != nil {
		return nil, nil, err
	}
	rawWantRes, err1 := json.Marshal(wantResults)
	rawGotRes, err2 := json.Marshal(tr.OptionResults)
	if err1 != nil || err2 != nil || !bytes.Equal(rawWantRes, rawGotRes) {
		return nil, nil, ErrTwoPhaseTally
	}

	wantTallies, wantWinner, wantDeadlock := evaluateTwoPhaseOutcome(spec, freeze.Options, synthProof, wantSnap.ParticipatingCount, wantSnap.ParticipatingWeight, factSet)
	if tr.WinningOptionID != wantWinner || tr.DeadlockReason != wantDeadlock {
		return nil, nil, ErrTwoPhaseTally
	}
	rawWantTallies, err1 := json.Marshal(wantTallies)
	rawGotTallies, err2 := json.Marshal(tr.OptionTallies)
	if err1 != nil || err2 != nil || !bytes.Equal(rawWantTallies, rawGotTallies) {
		return nil, nil, ErrTwoPhaseTally
	}

	wantTallyDigest, err := computeTwoPhaseThresholdTallyDigest(tr)
	if err != nil || tr.TallyDigest != wantTallyDigest {
		return nil, nil, ErrTwoPhaseTally
	}
	return pre.facts, factSet, nil
}

func cloneTwoPhaseThresholdPartial(p TwoPhaseThresholdPartialDecryption) TwoPhaseThresholdPartialDecryption {
	out := TwoPhaseThresholdPartialDecryption{
		AccordID:               p.AccordID,
		SpecDigest:             p.SpecDigest,
		FreezeCommitmentDigest: p.FreezeCommitmentDigest,
		AggregateDigest:        p.AggregateDigest,
		AuthorityIndex:         p.AuthorityIndex,
		AuthorityActor:         p.AuthorityActor,
		CreatedAt:              p.CreatedAt,
		Signature:              slices.Clone(p.Signature),
	}
	if len(p.Options) > 0 {
		out.Options = make([]TwoPhaseThresholdOptionPartialShare, len(p.Options))
		for i, o := range p.Options {
			co := TwoPhaseThresholdOptionPartialShare{
				OptionID:           o.OptionID,
				ApproveCountShare:  cloneThresholdPartialShare(o.ApproveCountShare),
				ApproveWeightShare: cloneThresholdPartialShare(o.ApproveWeightShare),
				DissentCountShare:  cloneThresholdPartialShare(o.DissentCountShare),
				DissentWeightShare: cloneThresholdPartialShare(o.DissentWeightShare),
			}
			if len(o.RoleShares) > 0 {
				co.RoleShares = make([]TwoPhaseThresholdRolePartialShare, len(o.RoleShares))
				for j, rs := range o.RoleShares {
					co.RoleShares[j] = TwoPhaseThresholdRolePartialShare{
						Role:               rs.Role,
						ApproveCountShare:  cloneThresholdPartialShare(rs.ApproveCountShare),
						ApproveWeightShare: cloneThresholdPartialShare(rs.ApproveWeightShare),
					}
				}
			}
			out.Options[i] = co
		}
	}
	return out
}

// --- Bridge 3: ReplicatedAuthorityLog (EpochCommit QC) Anchoring Seams ---

// AnchorObjectID maps an arbitrary domain object identifier onto the canonical
// lowercase 64-hex SHA-256 ObjectID required by ReplicatedAuthorityLog.
// If id is already a valid 64-hex SHA-256 digest it is returned unchanged.
func AnchorObjectID(domain CheckpointDomain, id string) string {
	if protocolHash(id) {
		return id
	}
	h := sha256.New()
	_, _ = h.Write([]byte(AnchorObjectIDDomain))
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(id))
	return hex.EncodeToString(h.Sum(nil))
}

// AnchorTwoPhaseThresholdAccord verifies bundle offline and anchors its decided
// threshold TallyDigest and FreezeOptionsCommitment into log under a
// quorum-certified EpochCommit QC.
func AnchorTwoPhaseThresholdAccord(
	log *ReplicatedAuthorityLog,
	bundle TwoPhaseThresholdAccordBundle,
	signers map[string]ed25519.PrivateKey,
	ts time.Time,
) (CertifiedCheckpoint, error) {
	if log == nil {
		return CertifiedCheckpoint{}, ErrNilAuthorityCluster
	}
	if err := VerifyTwoPhaseThresholdAccord(bundle); err != nil {
		return CertifiedCheckpoint{}, err
	}
	return log.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointAccord,
		Entries: []StateRootEntry{
			{
				Domain:   CheckpointAccord,
				ObjectID: AnchorObjectID(CheckpointAccord, bundle.Accord.Spec.AccordID),
				Head:     bundle.ThresholdTally.TallyDigest,
			},
		},
		SummaryHash: bundle.Accord.Freeze.CommitmentDigest,
	}, signers, ts)
}

func verifyAnchoredCheckpoint(set AuthoritySet, cp CertifiedCheckpoint, domain CheckpointDomain, objectID, head string, checkSummary bool, summary string) error {
	if err := VerifyEpochCommit(set, cp.Commit); err != nil {
		return err
	}
	payloadHash, canon, err := ComputeCheckpointPayloadHash(cp.Payload)
	if err != nil {
		return err
	}
	var entryDomain, entryObjID, entryHead string
	if len(canon.Entries) == 1 {
		entryDomain, entryObjID, entryHead = string(canon.Entries[0].Domain), canon.Entries[0].ObjectID, canon.Entries[0].Head
	}
	if res, err := accordcore.TryCheckAnchoredCheckpoint(accordcore.AnchoredCheckpointReq{
		PayloadHash: payloadHash, CommitPayloadHash: cp.Commit.PayloadHash,
		ExpectedDomain: string(domain), CanonDomain: string(canon.Domain),
		CheckSummary: checkSummary, ExpectedSummary: summary, CanonSummary: canon.SummaryHash,
		EntryCount: int64(len(canon.Entries)), EntryDomain: entryDomain,
		ExpectedObjectId: objectID, EntryObjectId: entryObjID, ExpectedHead: head, EntryHead: entryHead,
	}); err != nil || !res.Ok {
		return ErrCheckpointMismatch
	}
	return nil
}

// VerifyAnchoredTwoPhaseThresholdAccord performs pure offline verification of
// both bundle and its quorum-certified EpochCommit checkpoint against set.
func VerifyAnchoredTwoPhaseThresholdAccord(set AuthoritySet, bundle TwoPhaseThresholdAccordBundle, cp CertifiedCheckpoint) error {
	if err := VerifyTwoPhaseThresholdAccord(bundle); err != nil {
		return err
	}
	return verifyAnchoredCheckpoint(set, cp, CheckpointAccord, AnchorObjectID(CheckpointAccord, bundle.Accord.Spec.AccordID), bundle.ThresholdTally.TallyDigest, true, bundle.Accord.Freeze.CommitmentDigest)
}

// ComputeProtocolV3TranscriptDigest computes a domain-separated canonical
// SHA-256 digest pinning spec.Digest() and exec for EpochCommit anchoring.
func ComputeProtocolV3TranscriptDigest(spec ProtocolSpecV3, exec ProtocolV3Transcript) (string, error) {
	specDigest, err := spec.Digest()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(struct {
		SpecDigest string               `json:"spec_digest"`
		Transcript ProtocolV3Transcript `json:"transcript"`
	}{
		SpecDigest: specDigest,
		Transcript: exec,
	})
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(ProtocolV3TranscriptDigestDomain))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// AnchorProtocolV3Transcript verifies exec against spec offline (including full
// CausalSoD transcript replay when spec.SoDValidator is a *CausalSoDValidator)
// and commits its canonical transcript digest + spec digest into log under an
// EpochCommit QC.
func AnchorProtocolV3Transcript(
	log *ReplicatedAuthorityLog,
	spec ProtocolSpecV3,
	exec ProtocolV3Transcript,
	signers map[string]ed25519.PrivateKey,
	ts time.Time,
) (CertifiedCheckpoint, error) {
	if log == nil {
		return CertifiedCheckpoint{}, ErrNilAuthorityCluster
	}
	if cv, ok := spec.SoDValidator.(*CausalSoDValidator); ok {
		if err := cv.VerifyTranscriptAndProof(spec, exec); err != nil {
			return CertifiedCheckpoint{}, err
		}
	} else if err := VerifyProtocolV3Transcript(spec, exec); err != nil {
		return CertifiedCheckpoint{}, err
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return CertifiedCheckpoint{}, err
	}
	transcriptDigest, err := ComputeProtocolV3TranscriptDigest(spec, exec)
	if err != nil {
		return CertifiedCheckpoint{}, err
	}
	return log.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointProtocol,
		Entries: []StateRootEntry{
			{
				Domain:   CheckpointProtocol,
				ObjectID: AnchorObjectID(CheckpointProtocol, spec.ProtocolID),
				Head:     transcriptDigest,
			},
		},
		SummaryHash: specDigest,
	}, signers, ts)
}

// VerifyAnchoredProtocolV3Transcript performs pure offline verification of both
// (spec, exec) and its quorum-certified EpochCommit checkpoint against set.
func VerifyAnchoredProtocolV3Transcript(set AuthoritySet, spec ProtocolSpecV3, exec ProtocolV3Transcript, cp CertifiedCheckpoint) error {
	if cv, ok := spec.SoDValidator.(*CausalSoDValidator); ok {
		if err := cv.VerifyTranscriptAndProof(spec, exec); err != nil {
			return err
		}
	} else if err := VerifyProtocolV3Transcript(spec, exec); err != nil {
		return err
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return err
	}
	transcriptDigest, err := ComputeProtocolV3TranscriptDigest(spec, exec)
	if err != nil {
		return err
	}
	return verifyAnchoredCheckpoint(set, cp, CheckpointProtocol, AnchorObjectID(CheckpointProtocol, spec.ProtocolID), transcriptDigest, true, specDigest)
}

// AnchorStreamingWorkReport strictly verifies report (requiring worker-signed
// SealSigned) and anchors its SealedRootDigest into log under an EpochCommit QC.
func AnchorStreamingWorkReport(
	log *ReplicatedAuthorityLog,
	workerPub Public,
	report *StreamingWorkReport,
	signers map[string]ed25519.PrivateKey,
	ts time.Time,
) (CertifiedCheckpoint, error) {
	if log == nil {
		return CertifiedCheckpoint{}, ErrNilAuthorityCluster
	}
	if err := VerifyStreamingWorkReportStrict(workerPub, report); err != nil {
		return CertifiedCheckpoint{}, err
	}
	return log.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointGoal,
		Entries: []StateRootEntry{
			{
				Domain:   CheckpointGoal,
				ObjectID: AnchorObjectID(CheckpointGoal, report.TaskID),
				Head:     report.SealedRootDigest,
			},
		},
	}, signers, ts)
}

// VerifyAnchoredStreamingWorkReport performs pure offline strict verification
// of report and its quorum-certified EpochCommit checkpoint against set.
func VerifyAnchoredStreamingWorkReport(set AuthoritySet, workerPub Public, report *StreamingWorkReport, cp CertifiedCheckpoint) error {
	if err := VerifyStreamingWorkReportStrict(workerPub, report); err != nil {
		return err
	}
	return verifyAnchoredCheckpoint(set, cp, CheckpointGoal, AnchorObjectID(CheckpointGoal, report.TaskID), report.SealedRootDigest, false, "")
}
