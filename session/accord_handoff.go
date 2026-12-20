package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

type accordPeerSync struct {
	AccordID     string                           `json:"accord_id"`
	Participants []string                         `json:"participants"`
	Steps        []peerEnvelopeStep               `json:"steps"`
	Acked        map[string]map[string]AckPayload `json:"acked"`
}

// OpenAccord opens a native V3 PublicAccordV3 locally, caches its live state,
// records peer sync state, and returns the comlink-agreement-v3 envelope bytes.
// Enforces durable admission sealing for new Accords, nonce conflict rejection,
// and exact-spec idempotency without overwriting existing state on retry.
func (s *Session) OpenAccord(spec nex.PublicAccordV3Spec) (nex.PublicAccordV3Bundle, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accords == nil {
		return nex.PublicAccordV3Bundle{}, nil, errors.New("agreement: accord store unavailable")
	}
	if !publicAccordParticipant(spec, s.self.ID()) {
		return nex.PublicAccordV3Bundle{}, nil, adapter.ErrForeign
	}
	acc, err := nex.NewPublicAccordV3(spec)
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
	specDigest, err := spec.SpecDigest()
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}

	existing, loadErr := s.loadPublicAccordBundleLocked(spec.AccordID)
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		return nex.PublicAccordV3Bundle{}, nil, loadErr
	}
	if loadErr == nil {
		exDigest, derr := existing.Spec.SpecDigest()
		if derr != nil || exDigest != specDigest {
			return nex.PublicAccordV3Bundle{}, nil, adapter.ErrConflict
		}
		specCopy := existing.Spec
		raw, err := encode(Envelope{
			Kind:             kindPublicAccordOpen,
			ProtocolID:       spec.AccordID,
			PublicAccordSpec: &specCopy,
			Sender:           s.self,
			CommandHash:      specDigest,
		})
		if err != nil {
			return nex.PublicAccordV3Bundle{}, nil, err
		}
		return existing, raw, nil
	}

	if idx, verr := s.accords.View(spec.AccordID); verr == nil {
		if idx.SpecDigest != specDigest {
			return nex.PublicAccordV3Bundle{}, nil, adapter.ErrConflict
		}
		return nex.PublicAccordV3Bundle{}, nil, nex.ErrPublicAccordV3Phase
	} else if !errors.Is(verr, nex.ErrNotFound) {
		return nex.PublicAccordV3Bundle{}, nil, verr
	}

	sealed, _, gateErr := s.box.AdmissionSealed()
	if gateErr != nil {
		return nex.PublicAccordV3Bundle{}, nil, gateErr
	}
	if sealed {
		return nex.PublicAccordV3Bundle{}, nil, adapter.ErrAdmissionStopped
	}
	if spec.Nonce != "" {
		if err := s.checkAndBindNonceLocked(spec.Nonce, "pubaccord:"+spec.AccordID); err != nil {
			return nex.PublicAccordV3Bundle{}, nil, err
		}
	}

	bundle := acc.Bundle()
	if err := s.savePublicAccordBundleLocked(bundle); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	s.publicLive[spec.AccordID] = acc
	specCopy := bundle.Spec
	raw, err := encode(Envelope{
		Kind:             kindPublicAccordOpen,
		ProtocolID:       spec.AccordID,
		PublicAccordSpec: &specCopy,
		Sender:           s.self,
		CommandHash:      specDigest,
	})
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	if err := s.recordAccordStepLocked(spec.AccordID, bundle.Spec.Participants, "__accord_open__", specDigest, raw, specDigest, string(nex.AccordPhaseOpen)); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	return bundle, raw, nil
}

// CastPublicBallot signs and casts a native V3 public Accord ballot locally,
// returning the updated bundle and comlink-agreement-v3 envelope bytes.
func (s *Session) CastPublicBallot(accordID string, revision uint64, choices map[string]nex.BallotPosition, rationaleHash string, castAt int64) (nex.PublicAccordV3Bundle, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, err := s.loadPublicAccordLiveLocked(accordID)
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	spec := acc.Bundle().Spec
	ballot, err := nex.SignPublicAccordV3Ballot(s.identity, spec, acc.ProposalStateDigest(), revision, choices, rationaleHash, castAt)
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	if err := acc.CastBallot(ballot); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	bundle := acc.Bundle()
	if err := s.savePublicAccordBundleLocked(bundle); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	cmdHash := nex.Hash(ballot)
	raw, err := encode(Envelope{
		Kind:               kindPublicAccordBallot,
		ProtocolID:         accordID,
		PublicAccordBallot: &ballot,
		Sender:             s.self,
		CommandHash:        cmdHash,
	})
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	if err := s.recordAccordStepLocked(accordID, spec.Participants, "ballot-"+cmdHash[:16], cmdHash, raw, cmdHash, string(nex.AccordPhaseOpen)); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	return bundle, raw, nil
}

// VetoPublicOption signs and records a bounded veto on a native V3 public Accord.
func (s *Session) VetoPublicOption(accordID, optionID, reasonHash string, evidenceIDs []string, vetoedAt int64) (nex.PublicAccordV3Bundle, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, err := s.loadPublicAccordLiveLocked(accordID)
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	spec := acc.Bundle().Spec
	veto, err := nex.SignPublicAccordV3Veto(s.identity, spec, acc.ProposalStateDigest(), optionID, reasonHash, evidenceIDs, vetoedAt)
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	if err := acc.CastVeto(veto); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	bundle := acc.Bundle()
	if err := s.savePublicAccordBundleLocked(bundle); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	cmdHash := nex.Hash(veto)
	raw, err := encode(Envelope{
		Kind:             kindPublicAccordVeto,
		ProtocolID:       accordID,
		PublicAccordVeto: &veto,
		Sender:           s.self,
		CommandHash:      cmdHash,
	})
	if err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	if err := s.recordAccordStepLocked(accordID, spec.Participants, "veto-"+cmdHash[:16], cmdHash, raw, cmdHash, string(nex.AccordPhaseOpen)); err != nil {
		return nex.PublicAccordV3Bundle{}, nil, err
	}
	return bundle, raw, nil
}

// ResolvePublicAccord resolves a live native V3 PublicAccordV3, commits its
// verified V3AccordExportBundle to the local AccordV3Store, and returns the
// derived index and comlink-agreement-v3 export envelope bytes.
func (s *Session) ResolvePublicAccord(accordID, reasonHash string, resolvedAt int64) (nex.AccordV3DerivedIndex, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, err := s.loadPublicAccordLiveLocked(accordID)
	if err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	if _, err := acc.Resolve(s.identity, reasonHash, resolvedAt); err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	bundle := acc.Bundle()
	if err := s.savePublicAccordBundleLocked(bundle); err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	delete(s.publicLive, accordID)
	exportBundle := nex.NewV3PublicAccordExportBundle(bundle)
	return s.putVerifiedAccordLocked(exportBundle, s.accordAuth.SoDContext)
}

// ExpirePublicAccord expires a live native V3 PublicAccordV3, commits its
// verified V3AccordExportBundle to the local AccordV3Store, and returns the
// derived index and comlink-agreement-v3 export envelope bytes.
func (s *Session) ExpirePublicAccord(accordID, reasonHash string, expiredAt int64) (nex.AccordV3DerivedIndex, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, err := s.loadPublicAccordLiveLocked(accordID)
	if err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	if _, err := acc.Expire(s.identity, reasonHash, expiredAt); err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	bundle := acc.Bundle()
	if err := s.savePublicAccordBundleLocked(bundle); err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	delete(s.publicLive, accordID)
	exportBundle := nex.NewV3PublicAccordExportBundle(bundle)
	return s.putVerifiedAccordLocked(exportBundle, s.accordAuth.SoDContext)
}

// PutVerifiedAccord verifies and commits any native V3 Accord export bundle
// (public, two_phase_sealed, or threshold_paillier) to the endpoint's private
// AccordV3Store and returns the derived index and comlink-agreement-v3 envelope.
func (s *Session) PutVerifiedAccord(bundle nex.V3AccordExportBundle, sodCtx nex.TrustedSoDContextV3) (nex.AccordV3DerivedIndex, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putVerifiedAccordLocked(bundle, sodCtx)
}

func (s *Session) putVerifiedAccordLocked(bundle nex.V3AccordExportBundle, sodCtx nex.TrustedSoDContextV3) (nex.AccordV3DerivedIndex, []byte, error) {
	if s.accords == nil {
		return nex.AccordV3DerivedIndex{}, nil, errors.New("agreement: accord store unavailable")
	}
	participants, accordID, ok := v3AccordParticipants(bundle)
	if !ok || !publicSliceHasID(participants, s.self.ID()) {
		return nex.AccordV3DerivedIndex{}, nil, adapter.ErrForeign
	}
	idx, err := s.accords.PutVerified(bundle, sodCtx)
	if err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	exportCopy := bundle
	raw, err := encode(Envelope{
		Kind:         kindAccordExport,
		ProtocolID:   accordID,
		AccordExport: &exportCopy,
		Sender:       s.self,
		CommandHash:  idx.Head,
	})
	if err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	if err := s.recordAccordStepLocked(accordID, participants, "__accord_export__", idx.Head, raw, idx.Head, string(idx.Phase)); err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	return idx, raw, nil
}

// ViewAccord returns the local native V3 AccordV3DerivedIndex and per-peer convergence.
func (s *Session) ViewAccord(accordID string) (nex.AccordV3DerivedIndex, map[string]PeerSyncSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accords == nil {
		return nex.AccordV3DerivedIndex{}, nil, errors.New("agreement: accord store unavailable")
	}
	idx, err := s.accords.View(accordID)
	if err != nil {
		return nex.AccordV3DerivedIndex{}, nil, err
	}
	conv, _ := s.accordConvergenceLocked(accordID)
	return idx, conv, nil
}

// ExportAccord returns the offline-verifiable V3AccordExportBundle for accordID.
func (s *Session) ExportAccord(accordID string) (nex.V3AccordExportBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accords == nil {
		return nex.V3AccordExportBundle{}, errors.New("agreement: accord store unavailable")
	}
	return s.accords.ExportBundle(accordID)
}

// PendingAccordEnvelopes returns causal-order signed Accord envelopes not yet
// acknowledged by peerPublicID.
func (s *Session) PendingAccordEnvelopes(peerPublicID, accordID string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handoffs == nil {
		return nil, nil
	}
	ids := []string{accordID}
	if accordID == "" {
		var err error
		ids, err = s.listTrackedAccordsLocked()
		if err != nil {
			return nil, err
		}
	}
	var out [][]byte
	for _, aid := range ids {
		ps, err := s.loadAccordSyncLocked(aid)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if !slices.Contains(ps.Participants, peerPublicID) {
			continue
		}
		acks := ps.Acked[peerPublicID]
		for _, st := range ps.Steps {
			if _, ok := acks[st.CommandHash]; !ok {
				out = append(out, bytes.Clone(st.Envelope))
			}
		}
	}
	return out, nil
}

// PrepareHandoff verifies a finalized native V3 TaskHandoffV3 offline against
// pins, saves the verified proof in the endpoint's private handoff store, and
// returns the comlink-agreement-v3 envelope bytes for wire transmission.
func (s *Session) PrepareHandoff(h nex.TaskHandoffV3, pins nex.TaskHandoffV3Pins) (nex.TaskResult, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !participantV3(h.Spec, s.self.ID()) {
		return nex.TaskResult{}, nil, adapter.ErrForeign
	}
	res, _, err := nex.VerifyTaskHandoffV3(h, pins)
	if err != nil {
		return nex.TaskResult{}, nil, err
	}
	hCopy := h
	pinsCopy := pins
	raw, err := encode(Envelope{
		Kind:        kindHandoff,
		ProtocolID:  pins.ExpectedTaskID,
		HandoffV3:   &hCopy,
		HandoffPins: &pinsCopy,
		Sender:      s.self,
		CommandHash: pins.ExpectedResultHash,
	})
	if err != nil {
		return nex.TaskResult{}, nil, err
	}
	if s.handoffs != nil {
		hJSON, err := nex.EncodeCanonicalJSON(hCopy, nex.MaxWireBundleBytes)
		if err != nil {
			return nex.TaskResult{}, nil, err
		}
		if existingRaw, rerr := s.handoffs.Read("handoff_" + pins.ExpectedTaskID); rerr == nil {
			if !bytes.Equal(existingRaw, hJSON) {
				return nex.TaskResult{}, nil, adapter.ErrConflict
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nex.TaskResult{}, nil, rerr
		} else if err := s.handoffs.Write("handoff_"+pins.ExpectedTaskID, hJSON); err != nil {
			return nex.TaskResult{}, nil, err
		}
	}
	return res, raw, nil
}

// GetHandoff loads a previously verified native V3 TaskHandoffV3 by taskID.
func (s *Session) GetHandoff(taskID string) (nex.TaskHandoffV3, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handoffs == nil {
		return nex.TaskHandoffV3{}, nex.ErrNotFound
	}
	raw, err := s.handoffs.Read("handoff_" + taskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nex.TaskHandoffV3{}, nex.ErrNotFound
		}
		return nex.TaskHandoffV3{}, err
	}
	var h nex.TaskHandoffV3
	if err := nex.DecodeStrictJSON(raw, nex.MaxWireBundleBytes, &h); err != nil {
		return nex.TaskHandoffV3{}, err
	}
	return h, nil
}

func (s *Session) incomingPublicAccordOpenLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	if s.accords == nil || env.PublicAccordSpec == nil {
		return nil, adapter.ErrForeign
	}
	spec := *env.PublicAccordSpec
	if !publicAccordParticipant(spec, s.self.ID()) || !publicAccordParticipant(spec, env.Sender.ID()) {
		return nil, adapter.ErrForeign
	}
	specDigest, err := spec.SpecDigest()
	if err != nil || specDigest != env.CommandHash || spec.AccordID != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	acc, err := nex.NewPublicAccordV3(spec)
	if err != nil {
		return nil, err
	}
	acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
	if existing, lerr := s.loadPublicAccordBundleLocked(spec.AccordID); lerr == nil {
		exDigest, derr := existing.Spec.SpecDigest()
		if derr != nil || exDigest != specDigest {
			return nil, adapter.ErrConflict
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return nil, lerr
	} else {
		if err := s.savePublicAccordBundleLocked(acc.Bundle()); err != nil {
			return nil, err
		}
		s.publicLive[spec.AccordID] = acc
	}
	if err := s.recordAccordStepLocked(spec.AccordID, spec.Participants, "__accord_open__", specDigest, rawPlain, specDigest, string(nex.AccordPhaseOpen)); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: spec.AccordID, CommandHash: specDigest, ReceiptHead: specDigest, Phase: string(nex.AccordPhaseOpen)}
	_ = s.markAccordPeerAckLocked(spec.AccordID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingPublicAccordBallotLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	if env.PublicAccordBallot == nil {
		return nil, adapter.ErrForeign
	}
	ballot := *env.PublicAccordBallot
	cmdHash := nex.Hash(ballot)
	if cmdHash != env.CommandHash || ballot.AccordID != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	acc, err := s.loadPublicAccordLiveLocked(env.ProtocolID)
	if err != nil {
		if errors.Is(err, nex.ErrPublicAccordV3Phase) {
			return nil, err
		}
		return nil, adapter.ErrForeign
	}
	spec := acc.Bundle().Spec
	if !publicAccordParticipant(spec, s.self.ID()) || !publicAccordParticipant(spec, env.Sender.ID()) {
		return nil, adapter.ErrForeign
	}
	// Idempotent check for exact duplicate ballot delivery.
	alreadyPresent := false
	for _, existing := range acc.Bundle().Ballots {
		if nex.Hash(existing) == cmdHash {
			alreadyPresent = true
			break
		}
	}
	if !alreadyPresent {
		if err := acc.CastBallot(ballot); err != nil {
			return nil, err
		}
		if err := s.savePublicAccordBundleLocked(acc.Bundle()); err != nil {
			return nil, err
		}
	}
	if err := s.recordAccordStepLocked(env.ProtocolID, spec.Participants, "ballot-"+cmdHash[:16], cmdHash, rawPlain, cmdHash, string(nex.AccordPhaseOpen)); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: cmdHash, ReceiptHead: cmdHash, Phase: string(nex.AccordPhaseOpen)}
	_ = s.markAccordPeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingPublicAccordVetoLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	if env.PublicAccordVeto == nil {
		return nil, adapter.ErrForeign
	}
	veto := *env.PublicAccordVeto
	cmdHash := nex.Hash(veto)
	if cmdHash != env.CommandHash || veto.AccordID != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	acc, err := s.loadPublicAccordLiveLocked(env.ProtocolID)
	if err != nil {
		if errors.Is(err, nex.ErrPublicAccordV3Phase) {
			return nil, err
		}
		return nil, adapter.ErrForeign
	}
	spec := acc.Bundle().Spec
	if !publicAccordParticipant(spec, s.self.ID()) || !publicAccordParticipant(spec, env.Sender.ID()) {
		return nil, adapter.ErrForeign
	}
	alreadyPresent := false
	for _, existing := range acc.Bundle().Vetoes {
		if nex.Hash(existing) == cmdHash {
			alreadyPresent = true
			break
		}
	}
	if !alreadyPresent {
		if err := acc.CastVeto(veto); err != nil {
			return nil, err
		}
		if err := s.savePublicAccordBundleLocked(acc.Bundle()); err != nil {
			return nil, err
		}
	}
	if err := s.recordAccordStepLocked(env.ProtocolID, spec.Participants, "veto-"+cmdHash[:16], cmdHash, rawPlain, cmdHash, string(nex.AccordPhaseOpen)); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: env.ProtocolID, CommandHash: cmdHash, ReceiptHead: cmdHash, Phase: string(nex.AccordPhaseOpen)}
	_ = s.markAccordPeerAckLocked(env.ProtocolID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingAccordExportLocked(env Envelope, rawPlain []byte) ([]byte, error) {
	if s.accords == nil || env.AccordExport == nil {
		return nil, adapter.ErrForeign
	}
	participants, accordID, ok := v3AccordParticipants(*env.AccordExport)
	if !ok || accordID != env.ProtocolID {
		return nil, adapter.ErrForeign
	}
	if !publicSliceHasID(participants, s.self.ID()) || !publicSliceHasID(participants, env.Sender.ID()) {
		return nil, adapter.ErrForeign
	}
	idx, err := s.accords.PutVerified(*env.AccordExport, s.accordAuth.SoDContext)
	if err != nil {
		return nil, err
	}
	if idx.Head != env.CommandHash {
		return nil, adapter.ErrForeign
	}
	if env.AccordExport.Public != nil {
		_ = s.savePublicAccordBundleLocked(*env.AccordExport.Public)
		delete(s.publicLive, accordID)
	}
	if err := s.recordAccordStepLocked(accordID, participants, "__accord_export__", idx.Head, rawPlain, idx.Head, string(idx.Phase)); err != nil {
		return nil, err
	}
	ack := AckPayload{ProtocolID: accordID, CommandHash: idx.Head, ReceiptHead: idx.Head, Phase: string(idx.Phase)}
	_ = s.markAccordPeerAckLocked(accordID, env.Sender.ID(), ack)
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) incomingHandoffLocked(env Envelope) ([]byte, error) {
	if env.HandoffV3 == nil || env.HandoffPins == nil ||
		env.HandoffPins.ExpectedTaskID == "" || env.HandoffPins.ExpectedResultHash == "" ||
		env.ProtocolID != env.HandoffPins.ExpectedTaskID ||
		env.CommandHash != env.HandoffPins.ExpectedResultHash {
		return nil, adapter.ErrForeign
	}
	if !participantV3(env.HandoffV3.Spec, s.self.ID()) || !participantV3(env.HandoffV3.Spec, env.Sender.ID()) {
		return nil, adapter.ErrForeign
	}
	pins := *env.HandoffPins
	if s.auth.SoDContext.RequireCausalSoD && !pins.SoDContext.RequireCausalSoD {
		pins.SoDContext = s.auth.SoDContext
	}
	res, _, err := nex.VerifyTaskHandoffV3(*env.HandoffV3, pins)
	if err != nil {
		return nil, adapter.ErrForeign
	}
	if s.handoffs != nil {
		hJSON, merr := nex.EncodeCanonicalJSON(env.HandoffV3, nex.MaxWireBundleBytes)
		if merr != nil {
			return nil, merr
		}
		if existingRaw, rerr := s.handoffs.Read("handoff_" + env.HandoffPins.ExpectedTaskID); rerr == nil {
			if !bytes.Equal(existingRaw, hJSON) {
				return nil, adapter.ErrConflict
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, rerr
		} else if werr := s.handoffs.Write("handoff_"+env.HandoffPins.ExpectedTaskID, hJSON); werr != nil {
			return nil, werr
		}
	}
	ack := AckPayload{
		ProtocolID:  env.HandoffPins.ExpectedTaskID,
		CommandHash: env.HandoffPins.ExpectedResultHash,
		ReceiptHead: res.Head,
		Phase:       string(res.Outcome),
	}
	return s.signAckEnvelopeLocked(ack)
}

func (s *Session) signAckEnvelopeLocked(ack AckPayload) ([]byte, error) {
	sig := nex.Sign(s.identity, ackSignDomain, ack)
	return encode(Envelope{
		Kind:         kindAck,
		ProtocolID:   ack.ProtocolID,
		Ack:          &ack,
		AckSignature: sig,
		Sender:       s.self,
		CommandHash:  ack.CommandHash,
	})
}

func publicAccordParticipant(spec nex.PublicAccordV3Spec, id string) bool {
	return publicSliceHasID(spec.Participants, id)
}

func publicSliceHasID(participants []nex.Public, id string) bool {
	for _, p := range participants {
		if p.ID() == id {
			return true
		}
	}
	return false
}

func v3AccordParticipants(bundle nex.V3AccordExportBundle) ([]nex.Public, string, bool) {
	switch bundle.WireKind {
	case nex.WireKindAccordPublicV3:
		if bundle.Public == nil {
			return nil, "", false
		}
		return bundle.Public.Spec.Participants, bundle.Public.Spec.AccordID, true
	case nex.WireKindAccordTwoPhaseSealedV3:
		if bundle.TwoPhaseSealed == nil {
			return nil, "", false
		}
		return bundle.TwoPhaseSealed.Spec.Participants, bundle.TwoPhaseSealed.Spec.AccordID, true
	case nex.WireKindAccordThresholdV3:
		if bundle.Threshold == nil {
			return nil, "", false
		}
		return bundle.Threshold.Accord.Spec.Participants, bundle.Threshold.Accord.Spec.AccordID, true
	default:
		return nil, "", false
	}
}

func (s *Session) savePublicAccordBundleLocked(bundle nex.PublicAccordV3Bundle) error {
	if s.handoffs == nil {
		return nil
	}
	raw, err := nex.EncodePublicAccordV3BundleCanonical(bundle)
	if err != nil {
		return err
	}
	return s.handoffs.Write("pub_accord_"+bundle.Spec.AccordID, raw)
}

func (s *Session) loadPublicAccordBundleLocked(accordID string) (nex.PublicAccordV3Bundle, error) {
	if s.handoffs == nil {
		return nex.PublicAccordV3Bundle{}, os.ErrNotExist
	}
	raw, err := s.handoffs.Read("pub_accord_" + accordID)
	if err != nil {
		return nex.PublicAccordV3Bundle{}, err
	}
	return nex.DecodePublicAccordV3BundleStrict(raw)
}

func (s *Session) loadPublicAccordLiveLocked(accordID string) (*nex.PublicAccordV3, error) {
	if live, ok := s.publicLive[accordID]; ok && live != nil {
		if live.Bundle().Outcome != nil {
			delete(s.publicLive, accordID)
			return nil, nex.ErrPublicAccordV3Phase
		}
		live.SetTrustedSoDContext(s.accordAuth.SoDContext)
		return live, nil
	}
	if s.accords != nil {
		if _, verr := s.accords.View(accordID); verr == nil {
			return nil, nex.ErrPublicAccordV3Phase
		} else if !errors.Is(verr, nex.ErrNotFound) {
			return nil, verr
		}
	}
	bundle, err := s.loadPublicAccordBundleLocked(accordID)
	if err != nil {
		return nil, err
	}
	if bundle.Outcome != nil {
		return nil, nex.ErrPublicAccordV3Phase
	}
	if len(bundle.Proposals) > 0 || len(bundle.Attests) > 0 || bundle.Freeze != nil {
		// Proposals/Attests/Freeze cannot be losslessly reconstructed without
		// re-signing; fail closed rather than silently dropping pre-restart state.
		return nil, nex.ErrPublicAccordV3Phase
	}
	acc, err := nex.NewPublicAccordV3(bundle.Spec)
	if err != nil {
		return nil, err
	}
	acc.SetTrustedSoDContext(s.accordAuth.SoDContext)
	for _, b := range bundle.Ballots {
		if err := acc.CastBallot(b); err != nil {
			return nil, err
		}
	}
	for _, v := range bundle.Vetoes {
		if err := acc.CastVeto(v); err != nil {
			return nil, err
		}
	}
	s.publicLive[accordID] = acc
	return acc, nil
}

func (s *Session) listTrackedAccordsLocked() ([]string, error) {
	if s.handoffs == nil {
		return nil, nil
	}
	raw, err := s.handoffs.Read("__accord_list__")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Session) loadAccordSyncLocked(accordID string) (accordPeerSync, error) {
	if s.handoffs == nil {
		return accordPeerSync{}, os.ErrNotExist
	}
	raw, err := s.handoffs.Read("accord_sync_" + accordID)
	if err != nil {
		return accordPeerSync{}, err
	}
	var ps accordPeerSync
	if err := json.Unmarshal(raw, &ps); err != nil {
		return accordPeerSync{}, err
	}
	if ps.AccordID != accordID {
		return accordPeerSync{}, errors.New("agreement: mismatched accord sync ID")
	}
	if ps.Acked == nil {
		ps.Acked = make(map[string]map[string]AckPayload)
	}
	return ps, nil
}

func (s *Session) saveAccordSyncLocked(ps accordPeerSync) error {
	if s.handoffs == nil {
		return nil
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	if err := s.handoffs.Write("accord_sync_"+ps.AccordID, raw); err != nil {
		return err
	}
	list, err := s.listTrackedAccordsLocked()
	if err != nil {
		return err
	}
	if !slices.Contains(list, ps.AccordID) {
		list = append(list, ps.AccordID)
		lraw, err := json.Marshal(list)
		if err != nil {
			return err
		}
		if err := s.handoffs.Write("__accord_list__", lraw); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) recordAccordStepLocked(accordID string, participants []nex.Public, reqID, cmdHash string, envBytes []byte, resultHead, resultPhase string) error {
	ps, err := s.loadAccordSyncLocked(accordID)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		pids := make([]string, 0, len(participants))
		for _, p := range participants {
			pids = append(pids, p.ID())
		}
		ps = accordPeerSync{
			AccordID:     accordID,
			Participants: pids,
			Acked:        make(map[string]map[string]AckPayload),
		}
	}
	for i, st := range ps.Steps {
		if st.CommandHash == cmdHash {
			if st.ResultHead == "" && resultHead != "" {
				ps.Steps[i].ResultHead = resultHead
				ps.Steps[i].ResultPhase = resultPhase
				return s.saveAccordSyncLocked(ps)
			}
			return nil
		}
	}
	ps.Steps = append(ps.Steps, peerEnvelopeStep{
		RequestID:   reqID,
		CommandHash: cmdHash,
		Envelope:    bytes.Clone(envBytes),
		ResultHead:  resultHead,
		ResultPhase: resultPhase,
	})
	return s.saveAccordSyncLocked(ps)
}

func (s *Session) markAccordPeerAckLocked(accordID, peerID string, ack AckPayload) error {
	if peerID == s.self.ID() {
		return nil
	}
	if ack.ProtocolID != accordID || ack.CommandHash == "" || ack.ReceiptHead == "" || ack.Phase == "" {
		return adapter.ErrForeign
	}
	ps, err := s.loadAccordSyncLocked(accordID)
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
	var finalizedIdx *nex.AccordV3DerivedIndex
	if s.accords != nil {
		if idx, verr := s.accords.View(accordID); verr == nil {
			finalizedIdx = &idx
		}
	}
	if !validAccordAckHeadAndPhase(ps, finalizedIdx, stepIdx, ack.ReceiptHead, ack.Phase) {
		return adapter.ErrForeign
	}
	if ps.Acked[peerID] == nil {
		ps.Acked[peerID] = make(map[string]AckPayload)
	}
	for i := 0; i <= stepIdx; i++ {
		ps.Acked[peerID][ps.Steps[i].CommandHash] = ack
	}
	return s.saveAccordSyncLocked(ps)
}

func validAccordAckHeadAndPhase(ps accordPeerSync, finalized *nex.AccordV3DerivedIndex, stepIdx int, head, phase string) bool {
	if head == "" || phase == "" {
		return false
	}
	for j := stepIdx; j < len(ps.Steps); j++ {
		if ps.Steps[j].ResultHead != "" && ps.Steps[j].ResultHead == head && ps.Steps[j].ResultPhase == phase {
			return true
		}
	}
	if finalized != nil && head == finalized.Head && phase == string(finalized.Phase) {
		return true
	}
	return false
}

func (s *Session) accordConvergenceLocked(accordID string) (map[string]PeerSyncSummary, error) {
	ps, err := s.loadAccordSyncLocked(accordID)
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
