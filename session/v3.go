package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session/internal/sessioncore"
)

const (
	v3TwoPhaseListKey   = "__twophase_list__"
	v3CausalSoDListKey  = "__causalsod_list__"
	v3StreamingListKey  = "__streaming_list__"
	v3SyncListKey       = "__v3sync_list__"
	v3SealedSlotApprove = "approve"
	v3SealedSlotDissent = "dissent"
)

// TwoPhaseAccordState holds durable persisted state for one v3 TwoPhaseSealedAccord
// inside the endpoint's AES-256-GCM .v3 store.
type TwoPhaseAccordState struct {
	SpecDigest        string                                   `json:"spec_digest"`
	Phase             nex.TwoPhaseAccordPhase                  `json:"phase"`
	Bundle            nex.TwoPhaseSealedAccordBundle           `json:"bundle"`
	ThresholdSnapshot *nex.TwoPhaseThresholdSnapshot           `json:"threshold_snapshot,omitempty"`
	ThresholdPartials []nex.TwoPhaseThresholdPartialDecryption `json:"threshold_partials,omitempty"`
	ThresholdTally    *nex.TwoPhaseThresholdTallyResult        `json:"threshold_tally,omitempty"`
}

// TwoPhaseAccordView summarizes one v3 TwoPhaseSealedAccord with convergence state.
type TwoPhaseAccordView struct {
	AccordID              string                     `json:"accord_id"`
	SpecDigest            string                     `json:"spec_digest"`
	Phase                 nex.TwoPhaseAccordPhase    `json:"phase"`
	ProposalCount         int                        `json:"proposal_count"`
	AttestCount           int                        `json:"attest_count"`
	FreezeCommitment      string                     `json:"freeze_commitment,omitempty"`
	BallotCount           int                        `json:"ballot_count"`
	ThresholdRequired     int                        `json:"threshold_required,omitempty"`
	ThresholdPartialCount int                        `json:"threshold_partial_count,omitempty"`
	WinningOptionID       string                     `json:"winning_option_id,omitempty"`
	DeadlockReason        nex.DeadlockReason         `json:"deadlock_reason,omitempty"`
	Peers                 map[string]PeerSyncSummary `json:"peers,omitempty"`
	State                 TwoPhaseAccordState        `json:"state"`
}

// VerifiedCausalSoDRecord stores a verified Nexum v3 CausalSoDProofBundle.
type VerifiedCausalSoDRecord struct {
	ProofID    string                     `json:"proof_id"`
	Digest     string                     `json:"digest"`
	VerifiedAt int64                      `json:"verified_at"`
	StageCount int                        `json:"stage_count"`
	ActorCount int                        `json:"actor_count"`
	Bundle     nex.CausalSoDProofBundle   `json:"bundle"`
	Peers      map[string]PeerSyncSummary `json:"peers,omitempty"`
}

// VerifiedStreamingReportRecord stores a strictly verified Nexum v3 SealSigned StreamingWorkReport.
type VerifiedStreamingReportRecord struct {
	TaskID           string                     `json:"task_id"`
	Generation       uint64                     `json:"generation"`
	WorkerID         string                     `json:"worker_id"`
	SealedRootDigest string                     `json:"sealed_root_digest"`
	CheckpointCount  int                        `json:"checkpoint_count"`
	FinalSummary     string                     `json:"final_summary"`
	VerifiedAt       int64                      `json:"verified_at"`
	WorkerPub        nex.Public                 `json:"worker_pub"`
	Report           nex.StreamingWorkReport    `json:"report"`
	Peers            map[string]PeerSyncSummary `json:"peers,omitempty"`
}

type v3PeerSync struct {
	ID           string                           `json:"id"`
	Participants []string                         `json:"participants"`
	Steps        []peerEnvelopeStep               `json:"steps"`
	Acked        map[string]map[string]AckPayload `json:"acked"`
}

type tpAttestSignPayload struct {
	AccordID   string            `json:"accord_id"`
	SpecDigest string            `json:"spec_digest"`
	AttesterID string            `json:"attester_id"`
	Height     uint64            `json:"height"`
	Payload    nex.AttestPayload `json:"payload"`
}

type tpFreezeSignPayload struct {
	AccordID         string `json:"accord_id"`
	SpecDigest       string `json:"spec_digest"`
	FreezeAuthority  string `json:"freeze_authority"`
	ProposalCount    int    `json:"proposal_count"`
	FreezeTimestamp  int64  `json:"freeze_timestamp"`
	CommitmentDigest string `json:"commitment_digest"`
}

type tpBallotSignPayload struct {
	AccordID               string                  `json:"accord_id"`
	SpecDigest             string                  `json:"spec_digest"`
	FreezeCommitmentDigest string                  `json:"freeze_commitment_digest"`
	ContextDigest          string                  `json:"context_digest"`
	VoterID                string                  `json:"voter_id"`
	Ballot                 nex.SealedBallotPayload `json:"ballot"`
	CastAt                 int64                   `json:"cast_at"`
}

func twoPhaseVerifyJSON(pub nex.Public, domain string, payload any, sig []byte) error {
	if err := pub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", nex.ErrTwoPhaseSignature, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nex.ErrTwoPhaseSignature
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	msg := make([]byte, 0, len(domain)+len(sum))
	msg = append(msg, domain...)
	msg = append(msg, sum[:]...)
	if !ed25519.Verify(pub.Signing, msg, sig) {
		return nex.ErrTwoPhaseSignature
	}
	return nil
}

func hashV3Object(domain string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isValid64Hex(s string) bool {
	ok, err := sessioncore.TryIsValid64Hex(s)
	return err == nil && ok
}

func twoPhaseParticipant(spec nex.TwoPhaseSealedAccordSpec, id string) (nex.Public, bool) {
	for _, p := range spec.Participants {
		if p.ID() == id {
			return p, true
		}
	}
	return nex.Public{}, false
}

func twoPhaseAttesterAllowed(spec nex.TwoPhaseSealedAccordSpec, id string) bool {
	_, isPart := twoPhaseParticipant(spec, id)
	if len(spec.AuthorizedAttesters) > maxSyncParticipantsCap {
		return false
	}
	ok, err := sessioncore.TryCheckV3AttesterAllowed(isPart, spec.AuthorizedAttesters, id)
	return err == nil && ok
}

func twoPhaseVoterAllowed(spec nex.TwoPhaseSealedAccordSpec, id string) bool {
	for _, v := range spec.Voters {
		if v.Actor == id {
			return true
		}
	}
	return false
}

func (s *Session) reconcileV3ListLocked(listKey, itemPrefix string, check func(string) error, expected map[string]bool) error {
	ids, err := readStringListIndex(s.v3, listKey)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		expected[filepath.Base(s.v3.fileForKey(listKey))] = true
	}
	for _, id := range ids {
		expected[filepath.Base(s.v3.fileForKey(itemPrefix+id))] = true
		if err := check(id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) reconcileV3Locked() error {
	if s.v3 == nil {
		return nil
	}
	expected := map[string]bool{}
	if err := s.reconcileV3ListLocked(v3TwoPhaseListKey, "twophase_", func(id string) error {
		st, err := s.loadTwoPhaseStateLocked(id)
		if err != nil {
			return err
		}
		if st.Bundle.Spec.AccordID != id {
			return errors.New("agreement: corrupt v3 twophase accord record")
		}
		if st.Bundle.Freeze == nil && st.Phase == nex.TwoPhaseOpenProposals {
			acc, err := nex.NewTwoPhaseSealedAccord(st.Bundle.Spec)
			if err != nil {
				return err
			}
			acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
			for _, p := range st.Bundle.Proposals {
				if err := acc.RecordSignedProposal(p); err != nil {
					return err
				}
			}
			s.twoPhaseLive[id] = acc
		}
		keyFile := filepath.Base(s.v3.fileForKey("sealedkey_" + id))
		if _, statErr := os.Stat(filepath.Join(s.v3.dir, keyFile)); statErr == nil {
			rawKey, rerr := s.v3.Read("sealedkey_" + id)
			if rerr != nil {
				return rerr
			}
			var ks nex.SealedTallyPrivateState
			if uerr := json.Unmarshal(rawKey, &ks); uerr != nil {
				return uerr
			}
			expected[keyFile] = true
		}
		return nil
	}, expected); err != nil {
		return err
	}
	if err := s.reconcileV3ListLocked(v3CausalSoDListKey, "causalsod_", func(id string) error {
		_, err := s.loadCausalSoDLocked(id)
		return err
	}, expected); err != nil {
		return err
	}
	if err := s.reconcileV3ListLocked(v3StreamingListKey, "streaming_", func(id string) error {
		_, err := s.loadStreamingReportLocked(id)
		return err
	}, expected); err != nil {
		return err
	}
	if err := s.reconcileV3ListLocked(v3SyncListKey, "v3sync_", func(id string) error {
		_, err := s.loadV3SyncLocked(id)
		return err
	}, expected); err != nil {
		return err
	}

	entries, err := os.ReadDir(s.v3.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".sync") {
			continue
		}
		if !expected[name] {
			return errors.New("agreement: unindexed or corrupt v3 record")
		}
	}
	return nil
}

func (s *Session) listV3IndexLocked(key string) ([]string, error) {
	return readStringListIndex(s.v3, key)
}

func (s *Session) addV3IndexLocked(key, item string) error {
	return addStringListIndex(s.v3, key, item)
}

func (s *Session) loadTwoPhaseStateLocked(accordID string) (TwoPhaseAccordState, error) {
	if s.v3 == nil {
		return TwoPhaseAccordState{}, errors.New("agreement: v3 store unavailable")
	}
	raw, err := s.v3.Read("twophase_" + accordID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TwoPhaseAccordState{}, nex.ErrNotFound
		}
		return TwoPhaseAccordState{}, err
	}
	var st TwoPhaseAccordState
	if err := json.Unmarshal(raw, &st); err != nil {
		return TwoPhaseAccordState{}, err
	}
	return st, nil
}

func (s *Session) saveTwoPhaseStateLocked(st TwoPhaseAccordState) error {
	if s.v3 == nil {
		return errors.New("agreement: v3 store unavailable")
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := s.v3.Write("twophase_"+st.Bundle.Spec.AccordID, raw); err != nil {
		return err
	}
	return s.addV3IndexLocked(v3TwoPhaseListKey, st.Bundle.Spec.AccordID)
}

func (s *Session) loadCausalSoDLocked(proofID string) (VerifiedCausalSoDRecord, error) {
	if s.v3 == nil {
		return VerifiedCausalSoDRecord{}, errors.New("agreement: v3 store unavailable")
	}
	raw, err := s.v3.Read("causalsod_" + proofID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VerifiedCausalSoDRecord{}, nex.ErrNotFound
		}
		return VerifiedCausalSoDRecord{}, err
	}
	var rec VerifiedCausalSoDRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	return rec, nil
}

func (s *Session) loadStreamingReportLocked(taskID string) (VerifiedStreamingReportRecord, error) {
	if s.v3 == nil {
		return VerifiedStreamingReportRecord{}, errors.New("agreement: v3 store unavailable")
	}
	raw, err := s.v3.Read("streaming_" + taskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VerifiedStreamingReportRecord{}, nex.ErrNotFound
		}
		return VerifiedStreamingReportRecord{}, err
	}
	var rec VerifiedStreamingReportRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	return rec, nil
}

func (s *Session) loadV3SyncLocked(id string) (v3PeerSync, error) {
	if s.v3 == nil {
		return v3PeerSync{}, os.ErrNotExist
	}
	raw, err := s.v3.Read("v3sync_" + id)
	if err != nil {
		return v3PeerSync{}, err
	}
	var ps v3PeerSync
	if err := json.Unmarshal(raw, &ps); err != nil {
		return v3PeerSync{}, err
	}
	if ps.ID != id {
		return v3PeerSync{}, errors.New("agreement: corrupt v3 peer sync id")
	}
	if ps.Acked == nil {
		ps.Acked = make(map[string]map[string]AckPayload)
	}
	return ps, nil
}

func (s *Session) saveV3SyncLocked(ps v3PeerSync) error {
	if s.v3 == nil {
		return nil
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	if err := s.v3.Write("v3sync_"+ps.ID, raw); err != nil {
		return err
	}
	return s.addV3IndexLocked(v3SyncListKey, ps.ID)
}

func (s *Session) recordV3StepLocked(id string, participants []nex.Public, reqID, cmdHash string, envBytes []byte) error {
	ps, err := s.loadV3SyncLocked(id)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pids := participantIDs(participants, true)
	if errors.Is(err, os.ErrNotExist) {
		ps = v3PeerSync{
			ID:           id,
			Participants: pids,
			Acked:        make(map[string]map[string]AckPayload),
		}
	} else {
		for _, pid := range pids {
			if !slices.Contains(ps.Participants, pid) {
				ps.Participants = append(ps.Participants, pid)
			}
		}
	}
	changed, err := recordSyncStepCore(&ps.Steps, reqID, cmdHash, envBytes, "", "", false)
	if err != nil || !changed {
		return err
	}
	return s.saveV3SyncLocked(ps)
}

func (s *Session) markV3PeerAckLocked(id, peerID string, ack AckPayload) (bool, error) {
	ps, err := s.loadV3SyncLocked(id)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return true, s.markV3PeerAckLoadedLocked(ps, id, peerID, ack)
}

func (s *Session) markV3PeerAckLoadedLocked(ps v3PeerSync, id, peerID string, ack AckPayload) error {
	changed, err := markPeerAckCore(
		"v3", s.self.ID(), id, peerID,
		ps.Participants, ps.Steps, ps.Acked, ack,
		"", "", "", false,
	)
	if err != nil || !changed {
		return err
	}
	return s.saveV3SyncLocked(ps)
}

func hasSyncStep(steps []peerEnvelopeStep, cmdHash string) bool {
	for _, st := range steps {
		if st.CommandHash == cmdHash {
			return true
		}
	}
	return false
}

func (s *Session) v3ConvergenceLocked(id string) (map[string]PeerSyncSummary, error) {
	ps, err := s.loadV3SyncLocked(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return summarizeConvergenceCore(s.self.ID(), ps.Participants, ps.Steps, ps.Acked)
}

// PendingV3Envelopes returns comlink-agreement-v3 wire envelopes for targetID
// (or all tracked v3 IDs when targetID == "") not yet acknowledged by peerPublicID.
func (s *Session) PendingV3Envelopes(peerPublicID, targetID string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v3 == nil {
		return nil, nil
	}
	ids := []string{targetID}
	if targetID == "" {
		var err error
		ids, err = s.listV3IndexLocked(v3SyncListKey)
		if err != nil {
			return nil, err
		}
	}
	var out [][]byte
	for _, id := range ids {
		ps, err := s.loadV3SyncLocked(id)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		pending, err := filterPendingEnvelopesCore(ps.Participants, ps.Steps, ps.Acked, peerPublicID, "")
		if err != nil {
			return nil, err
		}
		out = append(out, pending...)
	}
	return out, nil
}

func (s *Session) twoPhaseViewLocked(st TwoPhaseAccordState) (TwoPhaseAccordView, error) {
	peers, err := s.v3ConvergenceLocked(st.Bundle.Spec.AccordID)
	if err != nil {
		return TwoPhaseAccordView{}, err
	}
	var tpThr int64
	if st.Bundle.Spec.ThresholdPublicKey != nil {
		tpThr = int64(st.Bundle.Spec.ThresholdPublicKey.Threshold)
	}
	var freezeCommit, tallyWin, tallyDL, thWin, thDL string
	if st.Bundle.Freeze != nil {
		freezeCommit = st.Bundle.Freeze.CommitmentDigest
	}
	if st.Bundle.Tally != nil {
		tallyWin = st.Bundle.Tally.WinningOptionID
		tallyDL = string(st.Bundle.Tally.DeadlockReason)
	}
	if st.ThresholdTally != nil {
		thWin = st.ThresholdTally.WinningOptionID
		thDL = string(st.ThresholdTally.DeadlockReason)
	}
	vm, ferr := sessioncore.TryEvalTwoPhaseViewMeta(sessioncore.TwoPhaseViewMetaReq{
		HasTpk:       st.Bundle.Spec.ThresholdPublicKey != nil,
		TpThreshold:  tpThr,
		HasFreeze:    st.Bundle.Freeze != nil,
		FreezeCommit: freezeCommit,
		HasTally:     st.Bundle.Tally != nil,
		TallyWin:     tallyWin,
		TallyDl:      tallyDL,
		HasThTally:   st.ThresholdTally != nil,
		ThWin:        thWin,
		ThDl:         thDL,
	})
	if ferr != nil {
		return TwoPhaseAccordView{}, fmt.Errorf("agreement: two-phase view meta failed: %w", ferr)
	}
	return TwoPhaseAccordView{
		AccordID:              st.Bundle.Spec.AccordID,
		SpecDigest:            st.SpecDigest,
		Phase:                 st.Phase,
		ProposalCount:         len(st.Bundle.Proposals),
		AttestCount:           len(st.Bundle.Attests),
		FreezeCommitment:      vm.FreezeCommitment,
		BallotCount:           len(st.Bundle.Ballots),
		ThresholdRequired:     int(vm.ThresholdRequired),
		ThresholdPartialCount: len(st.ThresholdPartials),
		WinningOptionID:       vm.WinningOptionId,
		DeadlockReason:        nex.DeadlockReason(vm.DeadlockReason),
		Peers:                 peers,
		State:                 st,
	}, nil
}

func (s *Session) ensureLivePreFreezeLocked(st TwoPhaseAccordState) (*nex.TwoPhaseSealedAccord, error) {
	id := st.Bundle.Spec.AccordID
	// A peer can freeze proposals while this process has an open accord cached.
	// The persisted phase takes precedence, including after a session restart.
	pfRes, ferr := sessioncore.TryCanEditV3PreFreeze(st.Bundle.Freeze != nil, string(st.Phase))
	if ferr != nil {
		return nil, nex.ErrTwoPhasePhase
	}
	if !pfRes.Ok {
		return nil, mapSessionErr(pfRes.Err, nex.ErrTwoPhasePhase)
	}
	if acc, ok := s.twoPhaseLive[id]; ok {
		acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
		return acc, nil
	}
	acc, err := nex.NewTwoPhaseSealedAccord(st.Bundle.Spec)
	if err != nil {
		return nil, err
	}
	acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
	for _, p := range st.Bundle.Proposals {
		if err := acc.RecordSignedProposal(p); err != nil {
			return nil, err
		}
	}
	s.twoPhaseLive[id] = acc
	return acc, nil
}

// SaveTwoPhaseSealedKey encrypts and persists a single-authority SealedTallyPrivateState
// inside the endpoint's AES-256-GCM .v3 store (never exposed in views or wire messages).
func (s *Session) SaveTwoPhaseSealedKey(accordID string, key *nex.SealedTallyKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v3 == nil {
		return errors.New("agreement: v3 store unavailable")
	}
	ps, err := key.ExportPrivateState()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	return s.v3.Write("sealedkey_"+accordID, raw)
}

func (s *Session) loadTwoPhaseSealedKeyLocked(accordID string) (*nex.SealedTallyKey, error) {
	if s.v3 == nil {
		return nil, nex.ErrNotFound
	}
	raw, err := s.v3.Read("sealedkey_" + accordID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nex.ErrNotFound
		}
		return nil, err
	}
	var ps nex.SealedTallyPrivateState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, err
	}
	return nex.RestoreSealedTallyKey(ps)
}

// OpenTwoPhaseAccord initializes a v3 TwoPhaseSealedAccord, persists it in .v3,
// and returns the comlink-agreement-v3 open envelope for wire distribution.
func (s *Session) OpenTwoPhaseAccord(spec nex.TwoPhaseSealedAccordSpec) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := spec.Validate(); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	_, selfPart := twoPhaseParticipant(spec, s.self.ID())
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	specDigest := hex.EncodeToString(specDigestBytes[:])
	sealed, _, gateErr := s.box.AdmissionSealed()
	if gateErr != nil {
		return TwoPhaseAccordView{}, nil, gateErr
	}
	existing, loadErr := s.loadTwoPhaseStateLocked(spec.AccordID)
	if loadErr != nil && !errors.Is(loadErr, nex.ErrNotFound) {
		return TwoPhaseAccordView{}, nil, loadErr
	}
	res, ferr := sessioncore.TryValidateV3TwoPhaseOpen(
		false, selfPart, false, true, true, sealed,
		loadErr == nil, existing.SpecDigest, specDigest,
	)
	if ferr != nil {
		return TwoPhaseAccordView{}, nil, adapter.ErrForeign
	}
	if !res.Ok {
		return TwoPhaseAccordView{}, nil, mapSessionErr(res.Err, adapter.ErrConflict)
	}
	if res.Val {
		raw, err := encode(Envelope{
			Kind:         kindTwoPhaseOpen,
			ProtocolID:   spec.AccordID,
			TwoPhaseSpec: &existing.Bundle.Spec,
			Sender:       s.self,
			CommandHash:  specDigest,
		})
		if err != nil {
			return TwoPhaseAccordView{}, nil, err
		}
		view, err := s.twoPhaseViewLocked(existing)
		return view, raw, err
	}
	if spec.Nonce != "" {
		if err := s.checkAndBindNonceLocked(spec.Nonce, "twophase:"+spec.AccordID); err != nil {
			return TwoPhaseAccordView{}, nil, err
		}
	}
	acc, err := nex.NewTwoPhaseSealedAccord(spec)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
	st := TwoPhaseAccordState{
		SpecDigest: specDigest,
		Phase:      acc.Phase(),
		Bundle:     acc.Bundle(),
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	s.twoPhaseLive[spec.AccordID] = acc
	raw, err := encode(Envelope{
		Kind:         kindTwoPhaseOpen,
		ProtocolID:   spec.AccordID,
		TwoPhaseSpec: &st.Bundle.Spec,
		Sender:       s.self,
		CommandHash:  specDigest,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(spec.AccordID, spec.Participants, "twophase-open:"+spec.AccordID, specDigest, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// ProposeTwoPhaseOption proposes and signs a Phase-1 candidate option and
// returns the comlink-agreement-v3 envelope.
func (s *Session) ProposeTwoPhaseOption(accordID string, opt nex.AccordOption, proposedAt int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	proposedAt, err = evalV3TimestampCore("propose", proposedAt, time.Now().Unix(), 0, 0)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	acc, err := s.ensureLivePreFreezeLocked(st)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	prop, err := acc.ProposeOption(s.identity, opt, proposedAt)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseProposalSignDomain, prop)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle.Proposals = acc.Bundle().Proposals
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:             kindTwoPhasePropose,
		ProtocolID:       accordID,
		TwoPhaseProposal: &prop,
		Sender:           s.self,
		CommandHash:      cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, fmt.Sprintf("propose-%d", prop.ProposalSeq), cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// AttestTwoPhaseEvidence replays and signs an upstream EvidenceSlot attestation
// for an open or frozen TwoPhaseSealedAccord.
func (s *Session) AttestTwoPhaseEvidence(accordID string, payload nex.AttestPayload, height uint64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	existingBriefs, err := toV3AttestBriefs(st.Bundle.Attests)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	attRes, ferr := sessioncore.TryValidateV3Attest(sessioncore.V3AttestReq{
		IsIncoming:      false,
		Phase:           string(st.Phase),
		InEvidenceId:    payload.EvidenceID,
		ExistingAttests: existingBriefs,
	})
	if ferr != nil {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	if !attRes.Ok {
		return TwoPhaseAccordView{}, nil, mapSessionErr(attRes.Err, nex.ErrTwoPhasePhase)
	}
	acc := s.twoPhaseLive[accordID]
	if st.Phase == nex.TwoPhaseSealedVoting && (acc == nil || acc.Phase() != st.Phase) {
		// A remote freeze has no local tally object. Use Nexum to validate
		// and sign the evidence without caching a new, open accord.
		acc, err = nex.NewTwoPhaseSealedAccord(st.Bundle.Spec)
		if err != nil {
			return TwoPhaseAccordView{}, nil, err
		}
	}
	if acc == nil {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
	if _, err := acc.AttestEvidenceV3(s.identity, payload, height, s.accordAuth.SoDContext); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	attests := acc.Bundle().Attests
	if len(attests) == 0 {
		return TwoPhaseAccordView{}, nil, nex.ErrAccordEvidence
	}
	at := attests[len(attests)-1]
	st.Bundle.Attests = append(st.Bundle.Attests, at)
	cmdHash, err := hashV3Object(nex.TwoPhaseAttestSignDomain, at)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseAttest,
		ProtocolID:     accordID,
		TwoPhaseAttest: &at,
		Sender:         s.self,
		CommandHash:    cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "attest-"+at.Payload.EvidenceID, cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// FreezeTwoPhaseProposals atomically closes Phase 1, commits FreezeOptionsCommitment,
// and transitions the Accord to TwoPhaseSealedVoting.
func (s *Session) FreezeTwoPhaseProposals(accordID string, freezeTimestamp int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	freezeTimestamp, err = evalV3TimestampCore("freeze", freezeTimestamp, time.Now().Unix(), 0, 0)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	acc, err := s.ensureLivePreFreezeLocked(st)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	freeze, err := acc.FreezeProposals(s.identity, freezeTimestamp)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle.Freeze = acc.FreezeCommitment()
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseFreeze,
		ProtocolID:     accordID,
		TwoPhaseFreeze: &freeze,
		Sender:         s.self,
		CommandHash:    freeze.CommitmentDigest,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "freeze-"+freeze.CommitmentDigest, freeze.CommitmentDigest, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// VoteTwoPhaseSealed encrypts a binary NXOR01 CDS94 sealed ballot pinned to
// FreezeOptionsCommitment, records it locally, and returns the wire envelope.
func (s *Session) VoteTwoPhaseSealed(accordID string, choices map[string]nex.BallotPosition, rationaleHash string, castAt int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Freeze == nil || st.Phase != nex.TwoPhaseSealedVoting {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	castAt, err = evalV3TimestampCore("vote", castAt, time.Now().Unix(), st.Bundle.Freeze.FreezeTimestamp, 0)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if !twoPhaseVoterAllowed(st.Bundle.Spec, s.self.ID()) {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
	}
	ballot, err := nex.EncryptTwoPhaseSealedBallot(st.Bundle.Spec, *st.Bundle.Freeze, s.identity, choices, rationaleHash, castAt)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.applyVerifiedBallotLocked(&st, ballot); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseBallotSignDomain, ballot)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseBallot,
		ProtocolID:     accordID,
		TwoPhaseBallot: &ballot,
		Sender:         s.self,
		CommandHash:    cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "ballot-"+s.self.ID(), cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// TallyTwoPhaseAccord decrypts a single-authority TwoPhaseSealedAccord with
// GMR equality proofs, verifies the resulting bundle offline, persists it, and
// returns the wire envelope.
func (s *Session) TallyTwoPhaseAccord(accordID string, tallyKey *nex.SealedTallyKey, talliedAt int64) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tallyKey == nil {
		var lerr error
		tallyKey, lerr = s.loadTwoPhaseSealedKeyLocked(accordID)
		if lerr != nil {
			return TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
		}
	}
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Freeze == nil || st.Phase != nex.TwoPhaseSealedVoting {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	acc, ok := s.twoPhaseLive[accordID]
	if !ok || acc.Phase() != nex.TwoPhaseSealedVoting {
		return TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	talliedAt, err = evalV3TimestampCore("tally", talliedAt, time.Now().Unix(), st.Bundle.Freeze.FreezeTimestamp, maxBallotCastAt(st.Bundle.Ballots))
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if _, err := acc.Tally(s.identity, tallyKey, talliedAt); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	bundle := acc.Bundle()
	if err := nex.VerifyTwoPhaseSealedAccordWithContext(bundle, s.accordAuth.SoDContext); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseTallySignDomain, bundle.Tally)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle = bundle
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:           kindTwoPhaseTally,
		ProtocolID:     accordID,
		TwoPhaseBundle: &bundle,
		Sender:         s.self,
		CommandHash:    cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "tally-"+accordID, cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// PrepareTwoPhaseThresholdSnapshot computes the homomorphic Phase-2 aggregate
// ciphertext snapshot on a frozen threshold TwoPhaseSealedAccord (zero secret custody).
func (s *Session) PrepareTwoPhaseThresholdSnapshot(accordID string) (nex.TwoPhaseThresholdSnapshot, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	if st.Bundle.Spec.ThresholdPublicKey == nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, nex.ErrTwoPhaseSpec
	}
	acc, ok := s.twoPhaseLive[accordID]
	if !ok {
		return nex.TwoPhaseThresholdSnapshot{}, nil, nex.ErrTwoPhasePhase
	}
	snap, err := nex.PrepareTwoPhaseThresholdSnapshot(acc, st.Bundle.Spec.ThresholdPublicKey)
	if err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	st.ThresholdSnapshot = &snap
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:         kindTwoPhaseThresholdPartial,
		ProtocolID:   accordID,
		TwoPhaseSnap: &snap,
		Sender:       s.self,
		CommandHash:  snap.AggregateDigest,
	})
	if err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "threshold-snap-"+snap.AggregateDigest, snap.AggregateDigest, raw); err != nil {
		return nex.TwoPhaseThresholdSnapshot{}, nil, err
	}
	return snap, raw, nil
}

// ComputeTwoPhaseThresholdPartial takes the local authority's ThresholdKeyShare from dist,
// computes its Ed25519-signed Chaum-Pedersen verifiable partial decryption over snap,
// verifies it fail-closed, stores it, and returns the wire envelope.
func (s *Session) ComputeTwoPhaseThresholdPartial(accordID string, snap nex.TwoPhaseThresholdSnapshot, dist *nex.ThresholdKeyDistribution, createdAt int64) (nex.TwoPhaseThresholdPartialDecryption, TwoPhaseAccordView, []byte, error) {
	if dist == nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
	}
	s.mu.Lock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	s.mu.Unlock()
	if err != nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Spec.ThresholdPublicKey == nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseSpec
	}
	share, ok := dist.TakeShare(s.self.ID())
	if !ok || share == nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseAuthority
	}
	defer share.Wipe()
	var freezeTS int64
	if st.Bundle.Freeze != nil {
		freezeTS = st.Bundle.Freeze.FreezeTimestamp
	}
	createdAt, err = evalV3TimestampCore("partial", createdAt, time.Now().Unix(), freezeTS, maxBallotCastAt(st.Bundle.Ballots))
	if err != nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, err
	}
	partial, err := nex.ComputeTwoPhaseThresholdPartial(
		st.Bundle.Spec.ThresholdPublicKey,
		st.Bundle.Spec.ThresholdAuthorities,
		snap,
		s.identity,
		share,
		createdAt,
	)
	if err != nil {
		return nex.TwoPhaseThresholdPartialDecryption{}, TwoPhaseAccordView{}, nil, err
	}
	view, raw, err := s.SubmitTwoPhaseThresholdPartial(accordID, snap, partial)
	return partial, view, raw, err
}

// SubmitTwoPhaseThresholdPartial verifies a Chaum-Pedersen TwoPhaseThresholdPartialDecryption
// against the Accord's pinned ThresholdPublicKey & Authorities, stores it, and
// returns the comlink-agreement-v3 envelope.
func (s *Session) SubmitTwoPhaseThresholdPartial(accordID string, snap nex.TwoPhaseThresholdSnapshot, partial nex.TwoPhaseThresholdPartialDecryption) (TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.applyVerifiedThresholdPartialLocked(&st, snap, &partial); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseThresholdPartialSignDomain, partial)
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:            kindTwoPhaseThresholdPartial,
		ProtocolID:      accordID,
		TwoPhaseSnap:    &snap,
		TwoPhasePartial: &partial,
		Sender:          s.self,
		CommandHash:     cmdHash,
	})
	if err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, fmt.Sprintf("partial-%d-%s", partial.AuthorityIndex, snap.AggregateDigest), cmdHash, raw); err != nil {
		return TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return view, raw, err
}

// FinalizeTwoPhaseThresholdTally combines >= t verified Chaum-Pedersen partial
// decryptions via Lagrange interpolation, verifies the complete threshold bundle
// offline, persists it, and returns the comlink-agreement-v3 envelope.
func (s *Session) FinalizeTwoPhaseThresholdTally(accordID string, talliedAt int64) (nex.TwoPhaseThresholdAccordBundle, TwoPhaseAccordView, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	if st.Bundle.Spec.ThresholdPublicKey == nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhaseSpec
	}
	acc, ok := s.twoPhaseLive[accordID]
	if !ok || acc.Phase() != nex.TwoPhaseSealedVoting {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, nex.ErrTwoPhasePhase
	}
	tbundle, err := nex.FinalizeTwoPhaseThresholdTally(
		acc,
		st.Bundle.Spec.ThresholdPublicKey,
		st.Bundle.Spec.ThresholdAuthorities,
		st.ThresholdPartials,
		talliedAt,
	)
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	if err := nex.VerifyTwoPhaseThresholdAccordWithContext(tbundle, s.accordAuth.SoDContext); err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle = tbundle.Accord
	st.ThresholdTally = tbundle.ThresholdTally
	cmdHash := tbundle.ThresholdTally.TallyDigest
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:                    kindTwoPhaseTally,
		ProtocolID:              accordID,
		TwoPhaseThresholdBundle: &tbundle,
		Sender:                  s.self,
		CommandHash:             cmdHash,
	})
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	if err := s.recordV3StepLocked(accordID, st.Bundle.Spec.Participants, "threshold-tally-"+accordID, cmdHash, raw); err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, TwoPhaseAccordView{}, nil, err
	}
	view, err := s.twoPhaseViewLocked(st)
	return tbundle, view, raw, err
}

// ViewTwoPhaseAccord returns the current persisted TwoPhaseAccordView.
func (s *Session) ViewTwoPhaseAccord(accordID string) (TwoPhaseAccordView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return TwoPhaseAccordView{}, err
	}
	return s.twoPhaseViewLocked(st)
}

// Self returns the local endpoint public identity bound to this Session.
func (s *Session) Self() nex.Public {
	return s.self
}

// ExportTwoPhaseBundle returns the stored TwoPhaseSealedAccordBundle.
func (s *Session) ExportTwoPhaseBundle(accordID string) (nex.TwoPhaseSealedAccordBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseSealedAccordBundle{}, err
	}
	return st.Bundle, nil
}

// ExportTwoPhaseThresholdBundle returns the finalized TwoPhaseThresholdAccordBundle.
func (s *Session) ExportTwoPhaseThresholdBundle(accordID string) (nex.TwoPhaseThresholdAccordBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.loadTwoPhaseStateLocked(accordID)
	if err != nil {
		return nex.TwoPhaseThresholdAccordBundle{}, err
	}
	if st.ThresholdTally == nil {
		return nex.TwoPhaseThresholdAccordBundle{}, nex.ErrTwoPhasePhase
	}
	return nex.TwoPhaseThresholdAccordBundle{
		Accord:         st.Bundle,
		ThresholdTally: st.ThresholdTally,
	}, nil
}

// VerifyAndStoreCausalSoD runs nex.VerifyCausalSoDProof fail-closed, persists the
// verified proof bundle, and returns the comlink-agreement-v3 envelope.
func (s *Session) VerifyAndStoreCausalSoD(proofID string, bundle nex.CausalSoDProofBundle, participants []nex.Public) (VerifiedCausalSoDRecord, []byte, error) {
	if err := nex.VerifyCausalSoDProof(bundle); err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	digest, err := hashV3Object("comlink-causal-sod/v3", bundle)
	if err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	if strings.TrimSpace(proofID) == "" {
		proofID = "sod-" + digest[:16]
	}
	if err := adapterID(proofID); err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, lerr := s.loadCausalSoDLocked(proofID); lerr == nil || !errors.Is(lerr, nex.ErrNotFound) {
		if lerr != nil {
			return VerifiedCausalSoDRecord{}, nil, lerr
		}
		if _, uerr := validateV3RecordUpsertCore(true, existing.Digest, digest); uerr != nil {
			return VerifiedCausalSoDRecord{}, nil, uerr
		}
		peers, err := s.v3ConvergenceLocked(proofID)
		if err != nil {
			return VerifiedCausalSoDRecord{}, nil, err
		}
		existing.Peers = peers
		raw, err := encode(Envelope{
			Kind:        kindCausalSoD,
			ProtocolID:  proofID,
			CausalSoD:   &existing.Bundle,
			Sender:      s.self,
			CommandHash: digest,
		})
		return existing, raw, err
	}

	rec, err := s.saveCausalSoDRecordLocked(proofID, digest, bundle)
	if err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:        kindCausalSoD,
		ProtocolID:  proofID,
		CausalSoD:   &bundle,
		Sender:      s.self,
		CommandHash: digest,
	})
	if err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	if len(participants) > 0 {
		if err := s.recordV3StepLocked(proofID, participants, "causalsod-"+proofID, digest, raw); err != nil {
			return VerifiedCausalSoDRecord{}, nil, err
		}
	}
	rec.Peers, err = s.v3ConvergenceLocked(proofID)
	if err != nil {
		return VerifiedCausalSoDRecord{}, nil, err
	}
	return rec, raw, nil
}

// GetCausalSoD returns a previously verified CausalSoDProofBundle record.
func (s *Session) GetCausalSoD(proofID string) (VerifiedCausalSoDRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadCausalSoDLocked(proofID)
	if err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	rec.Peers, err = s.v3ConvergenceLocked(proofID)
	if err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	return rec, nil
}

// VerifyAndStoreStreamingReport runs nex.VerifyStreamingWorkReportStrict (requiring
// SealSigned) fail-closed, persists the verified report, and returns the wire envelope.
func (s *Session) VerifyAndStoreStreamingReport(workerPub nex.Public, report nex.StreamingWorkReport, participants []nex.Public) (VerifiedStreamingReportRecord, []byte, error) {
	if err := nex.VerifyStreamingWorkReportStrict(workerPub, &report); err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	if err := adapterID(report.TaskID); err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	cmdHash := report.SealedRootDigest
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, lerr := s.loadStreamingReportLocked(report.TaskID); lerr == nil || !errors.Is(lerr, nex.ErrNotFound) {
		if lerr != nil {
			return VerifiedStreamingReportRecord{}, nil, lerr
		}
		if _, uerr := validateV3RecordUpsertCore(true, existing.SealedRootDigest, cmdHash); uerr != nil {
			return VerifiedStreamingReportRecord{}, nil, uerr
		}
		peers, err := s.v3ConvergenceLocked(report.TaskID)
		if err != nil {
			return VerifiedStreamingReportRecord{}, nil, err
		}
		existing.Peers = peers
		raw, err := encode(Envelope{
			Kind:            kindStreamingReport,
			ProtocolID:      report.TaskID,
			StreamingReport: &existing.Report,
			WorkerPub:       &existing.WorkerPub,
			Sender:          s.self,
			CommandHash:     cmdHash,
		})
		return existing, raw, err
	}

	rec, err := s.saveStreamingReportRecordLocked(workerPub, report)
	if err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	raw, err := encode(Envelope{
		Kind:            kindStreamingReport,
		ProtocolID:      report.TaskID,
		StreamingReport: &report,
		WorkerPub:       &workerPub,
		Sender:          s.self,
		CommandHash:     cmdHash,
	})
	if err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	if len(participants) > 0 {
		if err := s.recordV3StepLocked(report.TaskID, participants, "streaming-"+report.TaskID, cmdHash, raw); err != nil {
			return VerifiedStreamingReportRecord{}, nil, err
		}
	}
	rec.Peers, err = s.v3ConvergenceLocked(report.TaskID)
	if err != nil {
		return VerifiedStreamingReportRecord{}, nil, err
	}
	return rec, raw, nil
}

// GetStreamingReport returns a previously verified StreamingWorkReport record by taskID.
func (s *Session) GetStreamingReport(taskID string) (VerifiedStreamingReportRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadStreamingReportLocked(taskID)
	if err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	rec.Peers, err = s.v3ConvergenceLocked(taskID)
	if err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	return rec, nil
}

func (s *Session) incomingV3Locked(env Envelope, rawPlain []byte) ([]byte, error) {
	switch env.Kind {
	case kindTwoPhaseOpen:
		return s.incomingTwoPhaseOpenLocked(env, rawPlain)
	case kindTwoPhasePropose:
		return s.incomingTwoPhaseProposeLocked(env, rawPlain)
	case kindTwoPhaseAttest:
		return s.incomingTwoPhaseAttestLocked(env, rawPlain)
	case kindTwoPhaseFreeze:
		return s.incomingTwoPhaseFreezeLocked(env, rawPlain)
	case kindTwoPhaseBallot:
		return s.incomingTwoPhaseBallotLocked(env, rawPlain)
	case kindTwoPhaseTally:
		return s.incomingTwoPhaseTallyLocked(env, rawPlain)
	case kindTwoPhaseThresholdPartial:
		return s.incomingTwoPhaseThresholdPartialLocked(env, rawPlain)
	case kindCausalSoD:
		return s.incomingCausalSoDLocked(env, rawPlain)
	case kindStreamingReport:
		return s.incomingStreamingReportLocked(env, rawPlain)
	default:
		return nil, adapter.ErrForeign
	}
}

func (s *Session) ackAndSignV3Locked(id, senderID, cmdHash, receiptHead, phase string) ([]byte, error) {
	ack := AckPayload{ProtocolID: id, CommandHash: cmdHash, ReceiptHead: receiptHead, Phase: phase}
	ps, err := s.loadV3SyncLocked(id)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil && (len(ps.Steps) > maxSyncStepsCap || len(ps.Participants) > maxSyncParticipantsCap || hasSyncStep(ps.Steps, cmdHash)) {
		if merr := s.markV3PeerAckLoadedLocked(ps, id, senderID, ack); merr != nil {
			return nil, merr
		}
	}
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) saveCausalSoDRecordLocked(proofID, digest string, bundle nex.CausalSoDProofBundle) (VerifiedCausalSoDRecord, error) {
	rec := VerifiedCausalSoDRecord{
		ProofID:    proofID,
		Digest:     digest,
		VerifiedAt: time.Now().Unix(),
		StageCount: len(bundle.Stages),
		ActorCount: len(bundle.Actors),
		Bundle:     bundle,
	}
	rawRec, err := json.Marshal(rec)
	if err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	if err := s.v3.Write("causalsod_"+proofID, rawRec); err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	if err := s.addV3IndexLocked(v3CausalSoDListKey, proofID); err != nil {
		return VerifiedCausalSoDRecord{}, err
	}
	return rec, nil
}

func (s *Session) saveStreamingReportRecordLocked(workerPub nex.Public, report nex.StreamingWorkReport) (VerifiedStreamingReportRecord, error) {
	rec := VerifiedStreamingReportRecord{
		TaskID:           report.TaskID,
		Generation:       report.Generation,
		WorkerID:         report.WorkerID,
		SealedRootDigest: report.SealedRootDigest,
		CheckpointCount:  len(report.Checkpoints),
		FinalSummary:     report.FinalSummary,
		VerifiedAt:       time.Now().Unix(),
		WorkerPub:        workerPub,
		Report:           report,
	}
	rawRec, err := json.Marshal(rec)
	if err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	if err := s.v3.Write("streaming_"+report.TaskID, rawRec); err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	if err := s.addV3IndexLocked(v3StreamingListKey, report.TaskID); err != nil {
		return VerifiedStreamingReportRecord{}, err
	}
	return rec, nil
}

func (s *Session) incomingTwoPhaseOpenLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	spec := *env.TwoPhaseSpec
	if err := spec.Validate(); err != nil {
		return nil, adapter.ErrForeign
	}
	_, selfPart := twoPhaseParticipant(spec, s.self.ID())
	_, senderPart := twoPhaseParticipant(spec, env.Sender.ID())
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return nil, adapter.ErrForeign
	}
	specDigest := hex.EncodeToString(specDigestBytes[:])
	existing, lerr := s.loadTwoPhaseStateLocked(spec.AccordID)
	if lerr != nil && !errors.Is(lerr, nex.ErrNotFound) {
		return nil, lerr
	}
	res, ferr := sessioncore.TryValidateV3TwoPhaseOpen(
		true, selfPart, senderPart, spec.AccordID == env.ProtocolID, env.CommandHash == specDigest,
		false, lerr == nil, existing.SpecDigest, specDigest,
	)
	if ferr != nil {
		return nil, adapter.ErrForeign
	}
	if !res.Ok {
		return nil, mapSessionErr(res.Err, adapter.ErrForeign)
	}
	if res.Val {
		return s.ackAndSignV3Locked(spec.AccordID, env.Sender.ID(), env.CommandHash, specDigest, string(existing.Phase))
	}
	acc, err := nex.NewTwoPhaseSealedAccord(spec)
	if err != nil {
		return nil, err
	}
	acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
	st := TwoPhaseAccordState{
		SpecDigest: specDigest,
		Phase:      acc.Phase(),
		Bundle:     acc.Bundle(),
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	s.twoPhaseLive[spec.AccordID] = acc
	return s.ackAndSignV3Locked(spec.AccordID, env.Sender.ID(), env.CommandHash, specDigest, string(st.Phase))
}

func (s *Session) incomingTwoPhaseProposeLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	prop := *env.TwoPhaseProposal
	cmdHash, err := hashV3Object(nex.TwoPhaseProposalSignDomain, prop)
	if err != nil || cmdHash != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		if errors.Is(err, nex.ErrNotFound) {
			return nil, adapter.ErrForeign
		}
		return nil, err
	}
	if _, ok := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	for _, existing := range st.Bundle.Proposals {
		if exHash, herr := hashV3Object(nex.TwoPhaseProposalSignDomain, existing); herr == nil && exHash == cmdHash {
			return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, cmdHash, string(st.Phase))
		}
	}
	acc, err := s.ensureLivePreFreezeLocked(st)
	if err != nil {
		return nil, err
	}
	if err := acc.RecordSignedProposal(prop); err != nil {
		return nil, err
	}
	st.Phase = acc.Phase()
	st.Bundle.Proposals = acc.Bundle().Proposals
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, cmdHash, string(st.Phase))
}

func verifyAttestPayloadForSlot(spec nex.TwoPhaseSealedAccordSpec, slot nex.EvidenceSlot, at nex.TwoPhaseSignedAttest, sodCtx nex.TrustedSoDContextV3) error {
	_, _, err := nex.VerifyEvidenceAttestationV3(
		slot,
		at.Payload,
		at.AttesterID,
		at.Height,
		nex.GovernanceEvidenceScope{
			GateID:             spec.AccordID,
			AuthorityID:        spec.TallyAuthority,
			Purpose:            spec.Purpose,
			ProtocolGeneration: nex.WireGenerationV3,
		},
		sodCtx,
	)
	return err
}

func (s *Session) incomingTwoPhaseAttestLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	at := *env.TwoPhaseAttest
	cmdHash, err := hashV3Object(nex.TwoPhaseAttestSignDomain, at)
	st, serr := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if serr != nil {
		if errors.Is(serr, nex.ErrNotFound) {
			return nil, adapter.ErrForeign
		}
		return nil, serr
	}
	_, senderPart := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID())
	attAllowed := twoPhaseAttesterAllowed(st.Bundle.Spec, at.AttesterID)
	aPub, aPubOK := twoPhaseParticipant(st.Bundle.Spec, at.AttesterID)
	var verifyErr error
	if attAllowed && aPubOK {
		verifyErr = twoPhaseVerifyJSON(aPub, nex.TwoPhaseAttestSignDomain, tpAttestSignPayload{
			AccordID:   at.AccordID,
			SpecDigest: at.SpecDigest,
			AttesterID: at.AttesterID,
			Height:     at.Height,
			Payload:    at.Payload,
		}, at.Signature)
	}
	var slot *nex.EvidenceSlot
	var slotReqAttester string
	for i := range st.Bundle.Spec.Evidence {
		if st.Bundle.Spec.Evidence[i].ID == at.Payload.EvidenceID {
			slot = &st.Bundle.Spec.Evidence[i]
			slotReqAttester = slot.RequiredAttester
			break
		}
	}
	existingBriefs, berr := toV3AttestBriefs(st.Bundle.Attests)
	if berr != nil {
		return nil, berr
	}
	res, ferr := sessioncore.TryValidateV3Attest(sessioncore.V3AttestReq{
		IsIncoming:        true,
		SenderParticipant: senderPart,
		CmdHashMatches:    err == nil && cmdHash == env.CommandHash,
		Phase:             string(st.Phase),
		AtAccordId:        at.AccordID,
		SpecAccordId:      st.Bundle.Spec.AccordID,
		AtSpecDigest:      at.SpecDigest,
		StSpecDigest:      st.SpecDigest,
		AtHeight:          at.Height,
		AttesterAllowed:   attAllowed && aPubOK,
		AtAttesterId:      at.AttesterID,
		SlotFound:         slot != nil,
		SlotReqAttester:   slotReqAttester,
		InEvidenceId:      at.Payload.EvidenceID,
		InSigTag:          sigTag(at.Signature),
		SigOk:             verifyErr == nil,
		ExistingAttests:   existingBriefs,
	})
	if ferr != nil {
		return nil, adapter.ErrForeign
	}
	if !res.Ok {
		if res.Err == "ErrTwoPhaseSignature" && verifyErr != nil {
			return nil, verifyErr
		}
		return nil, mapSessionErr(res.Err, adapter.ErrForeign)
	}
	if res.Val {
		return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, cmdHash, string(st.Phase))
	}
	if err := verifyAttestPayloadForSlot(st.Bundle.Spec, *slot, at, s.accordAuth.SoDContext); err != nil {
		return nil, err
	}
	st.Bundle.Attests = append(st.Bundle.Attests, at)
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, cmdHash, string(st.Phase))
}

func (s *Session) incomingTwoPhaseFreezeLocked(env Envelope, _ []byte) ([]byte, error) {
	f := *env.TwoPhaseFreeze
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		if errors.Is(err, nex.ErrNotFound) {
			return nil, adapter.ErrForeign
		}
		return nil, err
	}
	spec := st.Bundle.Spec
	var maxPropTS int64
	for _, prop := range st.Bundle.Proposals {
		if prop.ProposedAt > maxPropTS {
			maxPropTS = prop.ProposedAt
		}
	}
	fPub, fPubOK := twoPhaseParticipant(spec, f.FreezeAuthority)
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return nil, err
	}
	accumulated := make([]nex.AccordOption, 0, len(spec.GenesisOptions)+len(st.Bundle.Proposals))
	accumulated = append(accumulated, spec.GenesisOptions...)
	for _, prop := range st.Bundle.Proposals {
		accumulated = append(accumulated, prop.Option)
	}
	slices.SortFunc(accumulated, func(a, b nex.AccordOption) int {
		return strings.Compare(a.ID, b.ID)
	})
	optionsMatch := len(f.Options) == len(accumulated)
	if optionsMatch {
		for i := range accumulated {
			b1, err1 := json.Marshal(accumulated[i])
			b2, err2 := json.Marshal(f.Options[i])
			if err1 != nil || err2 != nil || !bytes.Equal(b1, b2) {
				optionsMatch = false
				break
			}
		}
	}
	expectedDigest, derr := nex.ComputeFreezeOptionsCommitment(spec.AccordID, specDigestBytes, accumulated, len(st.Bundle.Proposals), f.FreezeTimestamp)
	var verifyErr error
	if fPubOK {
		verifyErr = twoPhaseVerifyJSON(fPub, nex.TwoPhaseFreezeSignDomain, tpFreezeSignPayload{
			AccordID:         f.AccordID,
			SpecDigest:       f.SpecDigest,
			FreezeAuthority:  f.FreezeAuthority,
			ProposalCount:    f.ProposalCount,
			FreezeTimestamp:  f.FreezeTimestamp,
			CommitmentDigest: f.CommitmentDigest,
		}, f.Signature)
	}
	res, ferr := sessioncore.TryValidateV3IncomingFreeze(sessioncore.V3FreezeValidateReq{
		FAccordId:              f.AccordID,
		SpecAccordId:           spec.AccordID,
		FSpecDigest:            f.SpecDigest,
		StSpecDigest:           st.SpecDigest,
		FAuthority:             f.FreezeAuthority,
		SpecFreezeAuthority:    spec.FreezeAuthority,
		SenderId:               env.Sender.ID(),
		EnvCmdHash:             env.CommandHash,
		FCommitmentDigest:      f.CommitmentDigest,
		FreezeTs:               f.FreezeTimestamp,
		FProposalCount:         int64(f.ProposalCount),
		StoredProposalsCount:   int64(len(st.Bundle.Proposals)),
		MinProposals:           int64(spec.MinProposals),
		MaxProposalTs:          maxPropTS,
		AuthorityIsParticipant: fPubOK,
		OptionsMatch:           optionsMatch,
		CommitmentMatches:      derr == nil && expectedDigest == f.CommitmentDigest,
		SigOk:                  verifyErr == nil,
		ExistingFreezePresent:  st.Bundle.Freeze != nil,
		ExistingFreezeMatches:  st.Bundle.Freeze != nil && st.Bundle.Freeze.CommitmentDigest == f.CommitmentDigest && bytes.Equal(st.Bundle.Freeze.Signature, f.Signature),
	})
	if ferr != nil {
		return nil, adapter.ErrForeign
	}
	if !res.Ok {
		if res.Err == "ErrTwoPhaseSignature" && verifyErr != nil {
			return nil, verifyErr
		}
		return nil, mapSessionErr(res.Err, nex.ErrTwoPhaseFreezeMismatch)
	}
	if res.Val {
		return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, f.CommitmentDigest, string(st.Phase))
	}
	fc := f
	st.Bundle.Freeze = &fc
	st.Phase = nex.TwoPhaseSealedVoting
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	// The pre-freeze cache can no longer represent the persisted state.
	delete(s.twoPhaseLive, spec.AccordID)
	return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, f.CommitmentDigest, string(st.Phase))
}

func isBinaryNXORProofBool(proof []byte) bool {
	ok, err := sessioncore.TryIsBinaryNxorProof(headUpTo5(proof), int64(len(proof)))
	return err == nil && ok
}

func (s *Session) applyVerifiedBallotLocked(st *TwoPhaseAccordState, ballot nex.TwoPhaseSealedBallot) error {
	if st.Bundle.Freeze == nil || st.Phase != nex.TwoPhaseSealedVoting {
		return nex.ErrTwoPhasePhase
	}
	spec := st.Bundle.Spec
	freeze := *st.Bundle.Freeze
	specDigestBytes, err := spec.SpecDigest()
	if err != nil {
		return err
	}
	expectedCtx := nex.TwoPhaseBallotContextDigest(spec.AccordID, specDigestBytes, freeze.CommitmentDigest)
	voterAllowed := twoPhaseVoterAllowed(spec, ballot.VoterID)
	vPub, vPubOK := twoPhaseParticipant(spec, ballot.VoterID)
	var verifyErr error
	if voterAllowed && vPubOK {
		verifyErr = twoPhaseVerifyJSON(vPub, nex.TwoPhaseBallotSignDomain, tpBallotSignPayload{
			AccordID:               ballot.AccordID,
			SpecDigest:             ballot.SpecDigest,
			FreezeCommitmentDigest: ballot.FreezeCommitmentDigest,
			ContextDigest:          ballot.ContextDigest,
			VoterID:                ballot.VoterID,
			Ballot:                 ballot.Ballot,
			CastAt:                 ballot.CastAt,
		}, ballot.Signature)
	}
	existingBallots, berr := toV3BallotMetas(st.Bundle.Ballots)
	if berr != nil {
		return berr
	}
	if len(ballot.Ballot.Options) > 64 {
		return nex.ErrTwoPhaseBallot
	}
	optMetas := make([]sessioncore.V3BallotOptMeta, len(ballot.Ballot.Options))
	for i, ob := range ballot.Ballot.Options {
		var expID string
		if i < len(freeze.Options) {
			expID = freeze.Options[i].ID
		}
		optMetas[i] = sessioncore.V3BallotOptMeta{
			ExpectedId:       expID,
			GotId:            ob.OptionID,
			DissentRandEmpty: len(ob.DissentRandomness) == 0,
			ApproveProofOk:   isBinaryNXORProofBool(ob.ApproveProof),
			DissentProofOk:   isBinaryNXORProofBool(ob.DissentProof),
			ExclusiveProofOk: isBinaryNXORProofBool(ob.ExclusiveProof),
		}
	}
	res, ferr := sessioncore.TryValidateV3ApplyBallot(sessioncore.V3BallotValidateReq{
		HasFreeze:               st.Bundle.Freeze != nil,
		Phase:                   string(st.Phase),
		AccordId:                ballot.AccordID,
		SpecAccordId:            spec.AccordID,
		VoterId:                 ballot.VoterID,
		CastAt:                  ballot.CastAt,
		SigTag:                  sigTag(ballot.Signature),
		FreezeTs:                freeze.FreezeTimestamp,
		RationaleHash:           ballot.Ballot.RationaleHash,
		SpecDigest:              ballot.SpecDigest,
		StSpecDigest:            st.SpecDigest,
		FreezeCommitmentDigest:  ballot.FreezeCommitmentDigest,
		StFreezeCommitmentDigest: freeze.CommitmentDigest,
		CtxDigest:               ballot.ContextDigest,
		ExpectedCtxDigest:       expectedCtx,
		VoterAllowed:            voterAllowed,
		VoterParticipant:        vPubOK,
		SigOk:                   verifyErr == nil,
		BallotMode:              string(spec.BallotMode),
		SingleChoiceProofLen:    int64(len(ballot.Ballot.SingleChoiceProof)),
		SingleChoiceProofNxor:   isBinaryNXORProofBool(ballot.Ballot.SingleChoiceProof),
		FreezeOptionsCount:      int64(len(freeze.Options)),
		ExistingBallots:         existingBallots,
		Options:                 optMetas,
	})
	if ferr != nil {
		return nex.ErrTwoPhaseBallot
	}
	if !res.Ok {
		if res.Err == "ErrTwoPhaseSignature" && verifyErr != nil {
			return verifyErr
		}
		return mapSessionErr(res.Err, nex.ErrTwoPhaseBallot)
	}
	if res.Val {
		return nil
	}
	if acc, liveOK := s.twoPhaseLive[spec.AccordID]; liveOK && acc.Phase() == nex.TwoPhaseSealedVoting {
		if err := acc.CastSealedBallot(ballot); err != nil {
			return err
		}
	}
	st.Bundle.Ballots = append(st.Bundle.Ballots, ballot)
	slices.SortFunc(st.Bundle.Ballots, func(a, b nex.TwoPhaseSealedBallot) int {
		return strings.Compare(a.VoterID, b.VoterID)
	})
	return nil
}

func (s *Session) incomingTwoPhaseBallotLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	ballot := *env.TwoPhaseBallot
	cmdHash, err := hashV3Object(nex.TwoPhaseBallotSignDomain, ballot)
	if err != nil || cmdHash != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		if errors.Is(err, nex.ErrNotFound) {
			return nil, adapter.ErrForeign
		}
		return nil, err
	}
	if _, ok := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	if err := s.applyVerifiedBallotLocked(&st, ballot); err != nil {
		return nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, cmdHash, string(st.Phase))
}

func (s *Session) applyVerifiedThresholdPartialLocked(st *TwoPhaseAccordState, snap nex.TwoPhaseThresholdSnapshot, partial *nex.TwoPhaseThresholdPartialDecryption) error {
	spec := st.Bundle.Spec
	existingMetas, perr := toV3PartialMetas(st.ThresholdPartials)
	if perr != nil {
		return perr
	}
	var pAuthIdx int64
	var pAuthActor, pAggDigest, pSigTag string
	var verifyErr error
	if partial != nil {
		pAuthIdx = int64(partial.AuthorityIndex)
		pAuthActor = partial.AuthorityActor
		pAggDigest = partial.AggregateDigest
		pSigTag = sigTag(partial.Signature)
		if spec.ThresholdPublicKey != nil && st.Bundle.Freeze != nil {
			verifyErr = nex.VerifyTwoPhaseThresholdPartial(spec.ThresholdPublicKey, spec.ThresholdAuthorities, snap, *partial)
		}
	}
	var freezeDigest string
	var freezeOptCount int64
	if st.Bundle.Freeze != nil {
		freezeDigest = st.Bundle.Freeze.CommitmentDigest
		freezeOptCount = int64(len(st.Bundle.Freeze.Options))
	}
	var existingSnapDigest string
	if st.ThresholdSnapshot != nil {
		existingSnapDigest = st.ThresholdSnapshot.AggregateDigest
	}
	res, ferr := sessioncore.TryValidateV3ApplyThresholdPartial(sessioncore.V3ThresholdPartialValidateReq{
		HasThresholdPk:         spec.ThresholdPublicKey != nil,
		HasFreeze:              st.Bundle.Freeze != nil,
		SnapAccordId:           snap.AccordID,
		SpecAccordId:           spec.AccordID,
		SnapSpecDigest:         snap.SpecDigest,
		StSpecDigest:           st.SpecDigest,
		SnapFreezeDigest:       snap.FreezeCommitmentDigest,
		StFreezeDigest:         freezeDigest,
		SnapAggDigest:          snap.AggregateDigest,
		SnapAggCount:           int64(len(snap.Aggregates)),
		FreezeOptCount:         freezeOptCount,
		HasExistingSnap:        st.ThresholdSnapshot != nil,
		ExistingSnapAggDigest:  existingSnapDigest,
		Phase:                  string(st.Phase),
		HasPartial:             partial != nil,
		PartialAuthIndex:       pAuthIdx,
		PartialAuthActor:       pAuthActor,
		PartialAggDigest:       pAggDigest,
		PartialSigTag:          pSigTag,
		PartialVerifyOk:        verifyErr == nil,
		ExistingPartials:       existingMetas,
	})
	if ferr != nil {
		return nex.ErrTwoPhaseTally
	}
	if !res.Ok {
		if res.Err == "ErrThresholdPartialProof" && verifyErr != nil {
			return verifyErr
		}
		return mapSessionErr(res.Err, nex.ErrTwoPhaseTally)
	}
	if res.Val == "noop" {
		return nil
	}
	if st.ThresholdSnapshot == nil {
		snapCopy := snap
		st.ThresholdSnapshot = &snapCopy
	}
	if res.Val == "snap_only" {
		return nil
	}
	st.ThresholdPartials = append(st.ThresholdPartials, *partial)
	slices.SortFunc(st.ThresholdPartials, func(a, b nex.TwoPhaseThresholdPartialDecryption) int {
		if a.AuthorityIndex < b.AuthorityIndex {
			return -1
		}
		if a.AuthorityIndex > b.AuthorityIndex {
			return 1
		}
		return 0
	})
	return nil
}

func (s *Session) incomingTwoPhaseThresholdPartialLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	st, err := s.loadTwoPhaseStateLocked(env.ProtocolID)
	if err != nil {
		if errors.Is(err, nex.ErrNotFound) {
			return nil, adapter.ErrForeign
		}
		return nil, err
	}
	if _, ok := twoPhaseParticipant(st.Bundle.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	snap := *env.TwoPhaseSnap
	if env.TwoPhasePartial == nil {
		if env.CommandHash != snap.AggregateDigest {
			return nil, adapter.ErrForeign
		}
	} else {
		cmdHash, err := hashV3Object(nex.TwoPhaseThresholdPartialSignDomain, *env.TwoPhasePartial)
		if err != nil || cmdHash != env.CommandHash {
			return nil, adapter.ErrForeign
		}
	}
	if err := s.applyVerifiedThresholdPartialLocked(&st, snap, env.TwoPhasePartial); err != nil {
		return nil, err
	}
	if err := s.saveTwoPhaseStateLocked(st); err != nil {
		return nil, err
	}
	return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, env.CommandHash, string(st.Phase))
}

func validateIncomingTallyAgainstExistingLocked(
	existing TwoPhaseAccordState,
	specDigest string,
	incomingBundle nex.TwoPhaseSealedAccordBundle,
	incomingThreshold *nex.TwoPhaseThresholdTallyResult,
	cmdHash string,
) (idempotent bool, err error) {
	exProps, err := toV3ProposalBriefs(existing.Bundle.Proposals)
	if err != nil {
		return false, err
	}
	incProps, err := toV3ProposalBriefs(incomingBundle.Proposals)
	if err != nil {
		return false, err
	}
	exAttests, err := toV3AttestBriefs(existing.Bundle.Attests)
	if err != nil {
		return false, err
	}
	incAttests, err := toV3AttestBriefs(incomingBundle.Attests)
	if err != nil {
		return false, err
	}
	exBallots, err := toV3BallotMetas(existing.Bundle.Ballots)
	if err != nil {
		return false, err
	}
	incBallots, err := toV3BallotMetas(incomingBundle.Ballots)
	if err != nil {
		return false, err
	}
	exPartials, err := toV3PartialMetas(existing.ThresholdPartials)
	if err != nil {
		return false, err
	}
	var incPartials []sessioncore.V3PartialMeta
	if incomingThreshold != nil {
		incPartials, err = toV3PartialMetas(incomingThreshold.PartialDecryptions)
		if err != nil {
			return false, err
		}
	}

	var thDigestMatch, thBytesMatch bool
	if existing.ThresholdTally != nil && incomingThreshold != nil {
		thDigestMatch = existing.ThresholdTally.TallyDigest == incomingThreshold.TallyDigest
		b1, err1 := json.Marshal(existing.ThresholdTally)
		b2, err2 := json.Marshal(incomingThreshold)
		thBytesMatch = err1 == nil && err2 == nil && bytes.Equal(b1, b2)
	}
	var tallyHashMatch, tallySigEq, tallyBytesMatch bool
	if existing.Bundle.Tally != nil && incomingBundle.Tally != nil {
		existingHash, herr := hashV3Object(nex.TwoPhaseTallySignDomain, existing.Bundle.Tally)
		tallyHashMatch = herr == nil && existingHash == cmdHash
		tallySigEq = bytes.Equal(existing.Bundle.Tally.Signature, incomingBundle.Tally.Signature)
		b1, err1 := json.Marshal(existing.Bundle.Tally)
		b2, err2 := json.Marshal(incomingBundle.Tally)
		tallyBytesMatch = err1 == nil && err2 == nil && bytes.Equal(b1, b2)
	}
	freezeMatches := false
	if existing.Bundle.Freeze != nil && incomingBundle.Freeze != nil {
		freezeMatches = incomingBundle.Freeze.CommitmentDigest == existing.Bundle.Freeze.CommitmentDigest &&
			incomingBundle.Freeze.FreezeTimestamp == existing.Bundle.Freeze.FreezeTimestamp &&
			bytes.Equal(incomingBundle.Freeze.Signature, existing.Bundle.Freeze.Signature)
	}
	snapMatch := existing.ThresholdSnapshot != nil && incomingThreshold != nil &&
		incomingThreshold.Snapshot.AggregateDigest == existing.ThresholdSnapshot.AggregateDigest

	res, ferr := sessioncore.TryValidateV3IncomingTallyAgainstExisting(sessioncore.V3TallyExistingReq{
		ExistingSpecDigest:         existing.SpecDigest,
		SpecDigest:                 specDigest,
		ExistingPhase:              string(existing.Phase),
		ExistingHasTally:           existing.Bundle.Tally != nil,
		ExistingHasThresholdTally:  existing.ThresholdTally != nil,
		IncomingHasThresholdTally:  incomingThreshold != nil,
		ThresholdTallyDigestMatch:  thDigestMatch,
		ThresholdTallyBytesMatch:   thBytesMatch,
		TallyHashMatch:             tallyHashMatch,
		TallySigEqual:              tallySigEq,
		TallyBytesMatch:            tallyBytesMatch,
		ExistingHasFreeze:          existing.Bundle.Freeze != nil,
		IncomingFreezeMatches:      freezeMatches,
		ExistingHasSnap:            existing.ThresholdSnapshot != nil,
		SnapAggDigestMatch:         snapMatch,
		ExistingProposals:          exProps,
		IncomingProposals:          incProps,
		ExistingAttests:            exAttests,
		IncomingAttests:            incAttests,
		ExistingBallots:            exBallots,
		IncomingBallots:            incBallots,
		ExistingPartials:           exPartials,
		IncomingPartials:           incPartials,
	})
	if ferr != nil {
		return false, nex.ErrTwoPhaseTally
	}
	if !res.Ok {
		return false, mapSessionErr(res.Err, nex.ErrTwoPhaseTally)
	}
	return res.Val, nil
}

func (s *Session) incomingTwoPhaseTallyLocked(env Envelope, _ []byte) ([]byte, error) {
	if env.TwoPhaseThresholdBundle != nil {
		tb := *env.TwoPhaseThresholdBundle
		if err := nex.VerifyTwoPhaseThresholdAccordWithContext(tb, s.accordAuth.SoDContext); err != nil {
			return nil, err
		}
		if _, ok := twoPhaseParticipant(tb.Accord.Spec, s.self.ID()); !ok {
			return nil, adapter.ErrForeign
		}
		if _, ok := twoPhaseParticipant(tb.Accord.Spec, env.Sender.ID()); !ok {
			return nil, adapter.ErrForeign
		}
		if tb.ThresholdTally == nil || env.CommandHash != tb.ThresholdTally.TallyDigest {
			return nil, adapter.ErrForeign
		}
		specDigestBytes, err := tb.Accord.Spec.SpecDigest()
		if err != nil {
			return nil, err
		}
		specDigest := hex.EncodeToString(specDigestBytes[:])
		existing, lerr := s.loadTwoPhaseStateLocked(tb.Accord.Spec.AccordID)
		if lerr != nil && !errors.Is(lerr, nex.ErrNotFound) {
			return nil, lerr
		}
		idempotent := false
		if lerr == nil {
			idempotent, err = validateIncomingTallyAgainstExistingLocked(existing, specDigest, tb.Accord, tb.ThresholdTally, env.CommandHash)
			if err != nil {
				return nil, err
			}
		}
		if !idempotent {
			snap := tb.ThresholdTally.Snapshot
			st := TwoPhaseAccordState{
				SpecDigest:        specDigest,
				Phase:             nex.TwoPhaseTallied,
				Bundle:            tb.Accord,
				ThresholdSnapshot: &snap,
				ThresholdPartials: tb.ThresholdTally.PartialDecryptions,
				ThresholdTally:    tb.ThresholdTally,
			}
			if err := s.saveTwoPhaseStateLocked(st); err != nil {
				return nil, err
			}
			delete(s.twoPhaseLive, tb.Accord.Spec.AccordID)
		}
		return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, env.CommandHash, string(nex.TwoPhaseTallied))
	}

	b := *env.TwoPhaseBundle
	if err := nex.VerifyTwoPhaseSealedAccordWithContext(b, s.accordAuth.SoDContext); err != nil {
		return nil, err
	}
	if _, ok := twoPhaseParticipant(b.Spec, s.self.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	if _, ok := twoPhaseParticipant(b.Spec, env.Sender.ID()); !ok {
		return nil, adapter.ErrForeign
	}
	cmdHash, err := hashV3Object(nex.TwoPhaseTallySignDomain, b.Tally)
	if err != nil || cmdHash != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	specDigestBytes, err := b.Spec.SpecDigest()
	if err != nil {
		return nil, err
	}
	specDigest := hex.EncodeToString(specDigestBytes[:])
	existing, lerr := s.loadTwoPhaseStateLocked(b.Spec.AccordID)
	if lerr != nil && !errors.Is(lerr, nex.ErrNotFound) {
		return nil, lerr
	}
	idempotent := false
	if lerr == nil {
		idempotent, err = validateIncomingTallyAgainstExistingLocked(existing, specDigest, b, nil, env.CommandHash)
		if err != nil {
			return nil, err
		}
	}
	if !idempotent {
		st := TwoPhaseAccordState{
			SpecDigest: specDigest,
			Phase:      nex.TwoPhaseTallied,
			Bundle:     b,
		}
		if err := s.saveTwoPhaseStateLocked(st); err != nil {
			return nil, err
		}
		delete(s.twoPhaseLive, b.Spec.AccordID)
	}
	return s.ackAndSignV3Locked(env.ProtocolID, env.Sender.ID(), env.CommandHash, env.CommandHash, string(nex.TwoPhaseTallied))
}

func (s *Session) incomingCausalSoDLocked(env Envelope, _ []byte) ([]byte, error) {
	if err := adapterID(env.ProtocolID); err != nil {
		return nil, adapter.ErrForeign
	}
	bundle := *env.CausalSoD
	if err := nex.VerifyCausalSoDProof(bundle); err != nil {
		return nil, err
	}
	digest, err := hashV3Object("comlink-causal-sod/v3", bundle)
	if err != nil || digest != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	if existing, lerr := s.loadCausalSoDLocked(env.ProtocolID); lerr == nil || !errors.Is(lerr, nex.ErrNotFound) {
		if lerr != nil {
			return nil, lerr
		}
		if _, uerr := validateV3RecordUpsertCore(true, existing.Digest, digest); uerr != nil {
			return nil, uerr
		}
		return s.signAckEnvelopeLocked(AckPayload{
			ProtocolID:  env.ProtocolID,
			CommandHash: env.CommandHash,
			ReceiptHead: digest,
			Phase:       "causal_sod_verified",
		})
	}
	if _, err := s.saveCausalSoDRecordLocked(env.ProtocolID, digest, bundle); err != nil {
		return nil, err
	}
	return s.signAckEnvelopeLocked(AckPayload{
		ProtocolID:  env.ProtocolID,
		CommandHash: env.CommandHash,
		ReceiptHead: digest,
		Phase:       "causal_sod_verified",
	})
}

func (s *Session) incomingStreamingReportLocked(env Envelope, _ []byte) ([]byte, error) {
	if err := adapterID(env.ProtocolID); err != nil {
		return nil, adapter.ErrForeign
	}
	report := *env.StreamingReport
	workerPub := *env.WorkerPub
	if err := nex.VerifyStreamingWorkReportStrict(workerPub, &report); err != nil {
		return nil, err
	}
	if report.SealedRootDigest != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	if existing, lerr := s.loadStreamingReportLocked(report.TaskID); lerr == nil || !errors.Is(lerr, nex.ErrNotFound) {
		if lerr != nil {
			return nil, lerr
		}
		if _, uerr := validateV3RecordUpsertCore(true, existing.SealedRootDigest, report.SealedRootDigest); uerr != nil {
			return nil, uerr
		}
		return s.signAckEnvelopeLocked(AckPayload{
			ProtocolID:  report.TaskID,
			CommandHash: report.SealedRootDigest,
			ReceiptHead: report.SealedRootDigest,
			Phase:       "streaming_report_verified",
		})
	}
	if _, err := s.saveStreamingReportRecordLocked(workerPub, report); err != nil {
		return nil, err
	}
	return s.signAckEnvelopeLocked(AckPayload{
		ProtocolID:  report.TaskID,
		CommandHash: report.SealedRootDigest,
		ReceiptHead: report.SealedRootDigest,
		Phase:       "streaming_report_verified",
	})
}
