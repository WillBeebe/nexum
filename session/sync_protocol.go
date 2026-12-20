package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

const nonceIndexStoreKey = "__nonce_index__"

type peerEnvelopeStep struct {
	RequestID   string `json:"request_id,omitempty"`
	CommandHash string `json:"command_hash"`
	Envelope    []byte `json:"envelope"`
	ResultHead  string `json:"result_head,omitempty"`
	ResultPhase string `json:"result_phase,omitempty"`
}

type protocolPeerSync struct {
	ProtocolID   string                           `json:"protocol_id"`
	Participants []string                         `json:"participants"`
	Steps        []peerEnvelopeStep               `json:"steps"`
	Acked        map[string]map[string]AckPayload `json:"acked"` // peerID -> commandHash -> verified AckPayload
}

// PeerSyncSummary reports durable per-peer delivery and cryptographic convergence
// state for one protocol without trusting switch_accepted or local StatusResolved.
type PeerSyncSummary struct {
	PeerID         string `json:"peer_id"`
	ConfirmedHead  string `json:"confirmed_head,omitempty"`
	ConfirmedPhase string `json:"confirmed_phase,omitempty"`
	PendingSteps   int    `json:"pending_steps"`
	Converged      bool   `json:"converged"`
}

// PendingPeerEnvelopes returns causal-order V3 agreement envelopes (open and
// apply) not yet cryptographically acknowledged by peerPublicID.
func (s *Session) PendingPeerEnvelopes(peerPublicID string, requestFilter string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reconcileAllPeerSyncLocked(); err != nil {
		return nil, err
	}
	ids, err := s.listTrackedProtocolsLocked()
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, pid := range ids {
		ps, err := s.ensureProtocolSyncLocked(pid)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(ps.Participants, peerPublicID) {
			continue
		}
		if requestFilter != "" {
			hasReq := false
			for _, st := range ps.Steps {
				if st.RequestID == requestFilter {
					hasReq = true
					break
				}
			}
			if !hasReq {
				continue
			}
		}
		peerAcks := ps.Acked[peerPublicID]
		for _, st := range ps.Steps {
			if _, ok := peerAcks[st.CommandHash]; !ok {
				out = append(out, bytes.Clone(st.Envelope))
			}
			if requestFilter != "" && st.RequestID == requestFilter {
				break
			}
		}
	}
	return out, nil
}

// PeerConvergence summarizes per-participant convergence for protocolID.
func (s *Session) PeerConvergence(protocolID string) (map[string]PeerSyncSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps, err := s.ensureProtocolSyncLocked(protocolID)
	if err != nil {
		return nil, err
	}
	res := make(map[string]PeerSyncSummary)
	for _, pid := range ps.Participants {
		if pid == s.self.ID() {
			continue
		}
		acks := ps.Acked[pid]
		pending := 0
		var lastHead, lastPhase string
		for _, st := range ps.Steps {
			if ack, ok := acks[st.CommandHash]; ok {
				lastHead = ack.ReceiptHead
				lastPhase = ack.Phase
			} else {
				pending++
			}
		}
		res[pid] = PeerSyncSummary{
			PeerID:         pid,
			ConfirmedHead:  lastHead,
			ConfirmedPhase: lastPhase,
			PendingSteps:   pending,
			Converged:      len(ps.Steps) > 0 && pending == 0,
		}
	}
	return res, nil
}

func (s *Session) buildSignedAckLocked(protocolID, commandHash string) ([]byte, error) {
	idx, err := s.store.View(protocolID)
	if err != nil {
		return nil, err
	}
	ack := AckPayload{
		ProtocolID:  protocolID,
		CommandHash: commandHash,
		ReceiptHead: derivedProtocolHead(idx),
		Phase:       idx.ProtocolPhase,
	}
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingAckLocked(env Envelope) error {
	if spec, _, _, err := s.loadProtocolStateLocked(env.ProtocolID); err == nil {
		if !participantV3(spec, s.self.ID()) || !participantV3(spec, env.Sender.ID()) {
			return adapter.ErrForeign
		}
		return s.markPeerAckLocked(env.ProtocolID, env.Sender.ID(), *env.Ack)
	}
	if s.accords != nil {
		if ab, err := s.accords.ExportBundle(env.ProtocolID); err == nil {
			if parts, _, ok := v3AccordParticipants(ab); ok {
				if !publicSliceHasID(parts, s.self.ID()) || !publicSliceHasID(parts, env.Sender.ID()) {
					return adapter.ErrForeign
				}
				return s.markAccordPeerAckLocked(env.ProtocolID, env.Sender.ID(), *env.Ack)
			}
		}
	}
	if pb, err := s.loadPublicAccordBundleLocked(env.ProtocolID); err == nil {
		if !publicAccordParticipant(pb.Spec, s.self.ID()) || !publicAccordParticipant(pb.Spec, env.Sender.ID()) {
			return adapter.ErrForeign
		}
		return s.markAccordPeerAckLocked(env.ProtocolID, env.Sender.ID(), *env.Ack)
	}
	if s.v3 != nil {
		if handled, err := s.markV3PeerAckLocked(env.ProtocolID, env.Sender.ID(), *env.Ack); handled || err != nil {
			return err
		}
	}
	if s.handoffs != nil {
		if raw, err := s.handoffs.Read("handoff_" + env.ProtocolID); err == nil {
			var h nex.TaskHandoffV3
			if decErr := nex.DecodeStrictJSON(raw, nex.MaxWireBundleBytes, &h); decErr != nil {
				return adapter.ErrForeign
			}
			if !participantV3(h.Spec, s.self.ID()) || !participantV3(h.Spec, env.Sender.ID()) {
				return adapter.ErrForeign
			}
			if env.Ack == nil ||
				env.Ack.ProtocolID != env.ProtocolID ||
				env.Ack.CommandHash != nex.Hash(h.Result) ||
				env.Ack.ReceiptHead != h.Result.Head ||
				env.Ack.Phase != string(h.Result.Outcome) {
				return adapter.ErrForeign
			}
			return nil
		}
	}
	return adapter.ErrForeign
}

func (s *Session) checkAndBindNonceLocked(nonce, protocolID string) error {
	var index map[string]string
	raw, err := s.peerSync.Read(nonceIndexStoreKey)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if jerr := json.Unmarshal(raw, &index); jerr != nil {
			return jerr
		}
	}
	if index == nil {
		index = make(map[string]string)
	}
	if prior, exists := index[nonce]; exists && prior != protocolID {
		return adapter.ErrConflict
	}
	index[nonce] = protocolID
	encoded, err := json.Marshal(index)
	if err != nil {
		return err
	}
	return s.peerSync.Write(nonceIndexStoreKey, encoded)
}

func (s *Session) listTrackedProtocolsLocked() ([]string, error) {
	var list []string
	raw, err := s.peerSync.Read("__protocol_list__")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if jerr := json.Unmarshal(raw, &list); jerr != nil {
			return nil, jerr
		}
	}
	return list, nil
}

func (s *Session) loadPeerSyncLocked(protocolID string) (protocolPeerSync, error) {
	raw, err := s.peerSync.Read("sync_" + protocolID)
	if err != nil {
		return protocolPeerSync{}, err
	}
	var ps protocolPeerSync
	if err := json.Unmarshal(raw, &ps); err != nil {
		return protocolPeerSync{}, err
	}
	if ps.ProtocolID != protocolID {
		return protocolPeerSync{}, errors.New("agreement: mismatched peer sync protocol ID")
	}
	if ps.Acked == nil {
		ps.Acked = make(map[string]map[string]AckPayload)
	}
	return ps, nil
}

func (s *Session) savePeerSyncLocked(ps protocolPeerSync) error {
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	if err := s.peerSync.Write("sync_"+ps.ProtocolID, raw); err != nil {
		return err
	}
	list, err := s.listTrackedProtocolsLocked()
	if err != nil {
		return err
	}
	if !slices.Contains(list, ps.ProtocolID) {
		list = append(list, ps.ProtocolID)
		lraw, merr := json.Marshal(list)
		if merr != nil {
			return merr
		}
		if werr := s.peerSync.Write("__protocol_list__", lraw); werr != nil {
			return werr
		}
	}
	return nil
}

func (s *Session) ensureProtocolSyncLocked(protocolID string) (protocolPeerSync, error) {
	ps, err := s.loadPeerSyncLocked(protocolID)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return protocolPeerSync{}, err
	}
	existsOnDisk := err == nil
	spec, _, _, serr := s.loadProtocolStateLocked(protocolID)
	if serr != nil {
		if existsOnDisk {
			return ps, nil
		}
		return protocolPeerSync{}, serr
	}
	return s.reconstructProtocolSyncLocked(protocolID, spec, ps, existsOnDisk)
}

func (s *Session) reconstructProtocolSyncLocked(protocolID string, spec nex.ProtocolSpecV3, ps protocolPeerSync, existsOnDisk bool) (protocolPeerSync, error) {
	dirty := !existsOnDisk
	if !existsOnDisk {
		pids := make([]string, 0, len(spec.Participants))
		for _, p := range spec.Participants {
			pids = append(pids, p.ID())
		}
		ps = protocolPeerSync{
			ProtocolID:   protocolID,
			Participants: pids,
			Acked:        make(map[string]map[string]AckPayload),
		}
	}
	knownStep := make(map[string]bool, len(ps.Steps))
	for _, st := range ps.Steps {
		knownStep[st.CommandHash] = true
	}

	specDigest, err := spec.Digest()
	if err != nil {
		return protocolPeerSync{}, err
	}
	if !knownStep[specDigest] {
		specCopy := spec
		openRaw, err := encode(Envelope{
			Kind:        kindOpen,
			ProtocolID:  protocolID,
			SpecV3:      &specCopy,
			Sender:      s.self,
			CommandHash: specDigest,
		})
		if err != nil {
			return protocolPeerSync{}, err
		}
		ps.Steps = append([]peerEnvelopeStep{{
			RequestID:   "__open__",
			CommandHash: specDigest,
			Envelope:    openRaw,
			ResultHead:  specDigest,
			ResultPhase: "open",
		}}, ps.Steps...)
		knownStep[specDigest] = true
		dirty = true
	}

	if unresolved, uerr := s.box.Unresolved(s.tenant); uerr == nil {
		for _, rec := range unresolved {
			if rec.Item.Kind != adapter.KindProtocol || rec.Item.AgreementID != protocolID {
				continue
			}
			cmdHash := adapter.CommandHash(rec.Item.SignedObject)
			if knownStep[cmdHash] {
				continue
			}
			envBytes, err := encode(Envelope{
				Kind:        kindApply,
				ProtocolID:  protocolID,
				Signed:      rec.Item.SignedObject,
				Sender:      s.self,
				CommandHash: cmdHash,
			})
			if err != nil {
				return protocolPeerSync{}, err
			}
			var resHead, resPhase string
			if rec.Original != nil {
				resHead = rec.Original.ReceiptHead
				resPhase = rec.Original.Phase
			}
			ps.Steps = append(ps.Steps, peerEnvelopeStep{
				RequestID:   rec.Item.OperationID,
				CommandHash: cmdHash,
				Envelope:    envBytes,
				ResultHead:  resHead,
				ResultPhase: resPhase,
			})
			knownStep[cmdHash] = true
			dirty = true
		}
	}

	if spec.Nonce != "" {
		if err := s.checkAndBindNonceLocked(spec.Nonce, protocolID); err != nil {
			return protocolPeerSync{}, err
		}
	}
	if dirty {
		if err := s.savePeerSyncLocked(ps); err != nil {
			return protocolPeerSync{}, err
		}
	}
	return ps, nil
}

func (s *Session) reconcileAllPeerSyncLocked() error {
	if raw, err := s.peerSync.Read(nonceIndexStoreKey); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	} else if err == nil {
		var idx map[string]string
		if jerr := json.Unmarshal(raw, &idx); jerr != nil {
			return jerr
		}
	}
	tracked, err := s.listTrackedProtocolsLocked()
	if err != nil {
		return err
	}
	pidSet := make(map[string]bool, len(tracked))
	for _, pid := range tracked {
		pidSet[pid] = true
	}
	if unresolved, uerr := s.box.Unresolved(s.tenant); uerr == nil {
		for _, rec := range unresolved {
			if rec.Item.Kind == adapter.KindProtocol && rec.Item.AgreementID != "" {
				pidSet[rec.Item.AgreementID] = true
			}
		}
	}
	for pid := range pidSet {
		if _, err := s.ensureProtocolSyncLocked(pid); err != nil {
			return err
		}
	}
	expectedFiles := map[string]bool{
		filepath.Base(s.peerSync.fileForKey(nonceIndexStoreKey)):  true,
		filepath.Base(s.peerSync.fileForKey("__protocol_list__")): true,
	}
	finalTracked, err := s.listTrackedProtocolsLocked()
	if err != nil {
		return err
	}
	for _, pid := range finalTracked {
		expectedFiles[filepath.Base(s.peerSync.fileForKey("sync_"+pid))] = true
	}
	syncEntries, err := os.ReadDir(s.peerSync.dir)
	if err != nil {
		return err
	}
	for _, ent := range syncEntries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".sync") {
			continue
		}
		if !expectedFiles[name] {
			return errors.New("agreement: unindexed or corrupt peer sync record")
		}
	}
	return s.reconcileV3Locked()
}

func (s *Session) recordSyncStepLocked(protocolID string, participants []nex.Public, requestID, cmdHash string, envBytes []byte, resultHead, resultPhase string) error {
	ps, err := s.loadPeerSyncLocked(protocolID)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		pids := make([]string, 0, len(participants))
		for _, p := range participants {
			pids = append(pids, p.ID())
		}
		ps = protocolPeerSync{
			ProtocolID:   protocolID,
			Participants: pids,
			Acked:        make(map[string]map[string]AckPayload),
		}
	}
	for i, st := range ps.Steps {
		if st.CommandHash == cmdHash {
			if st.ResultHead == "" && resultHead != "" {
				ps.Steps[i].ResultHead = resultHead
				ps.Steps[i].ResultPhase = resultPhase
				return s.savePeerSyncLocked(ps)
			}
			return nil
		}
	}
	ps.Steps = append(ps.Steps, peerEnvelopeStep{
		RequestID:   requestID,
		CommandHash: cmdHash,
		Envelope:    bytes.Clone(envBytes),
		ResultHead:  resultHead,
		ResultPhase: resultPhase,
	})
	return s.savePeerSyncLocked(ps)
}

func (s *Session) markPeerAckLocked(protocolID, peerID string, ack AckPayload) error {
	if peerID == s.self.ID() {
		return nil
	}
	if ack.ProtocolID != protocolID || ack.CommandHash == "" || ack.ReceiptHead == "" || ack.Phase == "" {
		return adapter.ErrForeign
	}
	ps, err := s.ensureProtocolSyncLocked(protocolID)
	if err != nil {
		return err
	}
	if !slices.Contains(ps.Participants, peerID) {
		return adapter.ErrForeign
	}
	stepIdx := -1
	for i, st := range ps.Steps {
		if st.CommandHash == ack.CommandHash {
			stepIdx = i
			break
		}
	}
	if stepIdx < 0 {
		return adapter.ErrForeign
	}
	idx, err := s.store.View(protocolID)
	if err != nil {
		return err
	}
	if !validAckHeadAndPhase(ps, idx, stepIdx, ack.ReceiptHead, ack.Phase) {
		return adapter.ErrForeign
	}
	if ps.Acked[peerID] == nil {
		ps.Acked[peerID] = make(map[string]AckPayload)
	}
	for i := 0; i <= stepIdx; i++ {
		ps.Acked[peerID][ps.Steps[i].CommandHash] = ack
	}
	return s.savePeerSyncLocked(ps)
}

func validAckHeadAndPhase(ps protocolPeerSync, idx nex.ProtocolV3DerivedIndex, stepIdx int, head, phase string) bool {
	if head == "" || phase == "" {
		return false
	}
	if stepIdx > 0 && head == idx.SpecDigest && phase == "open" {
		return false
	}
	for j := stepIdx; j < len(ps.Steps); j++ {
		if ps.Steps[j].ResultHead != "" && ps.Steps[j].ResultHead == head && ps.Steps[j].ResultPhase == phase {
			return true
		}
	}
	if head == derivedProtocolHead(idx) && phase == idx.ProtocolPhase {
		return true
	}
	return false
}

func (s *Session) hasUnconvergedPeerLocked(protocolID, cmdHash string) (bool, error) {
	ps, err := s.ensureProtocolSyncLocked(protocolID)
	if err != nil {
		return true, err
	}
	for _, pid := range ps.Participants {
		if pid == s.self.ID() {
			continue
		}
		if _, ok := ps.Acked[pid][cmdHash]; !ok {
			return true, nil
		}
	}
	return false, nil
}
