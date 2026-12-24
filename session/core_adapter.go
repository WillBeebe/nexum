package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session/internal/sessioncore"
)

const (
	maxSyncStepsCap        = 1024
	maxSyncParticipantsCap = 256
)

var errCorruptPeerSync = errors.New("agreement: corrupt peer sync record")

func mapSessionErr(code string, fallback error) error {
	switch code {
	case "ErrForeign":
		return adapter.ErrForeign
	case "ErrItem":
		return adapter.ErrItem
	case "ErrConflict":
		return adapter.ErrConflict
	case "ErrAdmissionStopped":
		return adapter.ErrAdmissionStopped
	case "ErrCorruptPeerSync":
		return errCorruptPeerSync
	case "ErrProtocolV3Spec":
		return nex.ErrProtocolV3Spec
	case "ErrProtocolEvidence":
		return nex.ErrProtocolEvidence
	case "ErrProtocolV3SoD":
		return nex.ErrProtocolV3SoD
	case "ErrProtocolPhase":
		return nex.ErrProtocolPhase
	case "ErrTerminalBindingMismatch":
		return nex.ErrTerminalBindingMismatch
	case "ErrTwoPhaseSpec":
		return nex.ErrTwoPhaseSpec
	case "ErrTwoPhasePhase":
		return nex.ErrTwoPhasePhase
	case "ErrTwoPhaseAuthority":
		return nex.ErrTwoPhaseAuthority
	case "ErrTwoPhaseSignature":
		return nex.ErrTwoPhaseSignature
	case "ErrTwoPhaseFreezeMismatch":
		return nex.ErrTwoPhaseFreezeMismatch
	case "ErrTwoPhaseBallot":
		return nex.ErrTwoPhaseBallot
	case "ErrTwoPhaseEquivocation":
		return nex.ErrTwoPhaseEquivocation
	case "ErrTwoPhaseTally":
		return nex.ErrTwoPhaseTally
	case "ErrThresholdDuplicateShare":
		return nex.ErrThresholdDuplicateShare
	case "ErrThresholdPartialProof":
		return nex.ErrThresholdPartialProof
	case "ErrAccordEvidence":
		return nex.ErrAccordEvidence
	default:
		if fallback != nil {
			return fallback
		}
		return errors.New("agreement: policy validation failed: " + code)
	}
}

func sigTag(sig []byte) string {
	if len(sig) <= 128 {
		return "x:" + hex.EncodeToString(sig)
	}
	sum := sha256.Sum256(sig)
	return "h:" + hex.EncodeToString(sum[:])
}

func participantIDs(participants []nex.Public, skipEmpty bool) []string {
	pids := make([]string, 0, len(participants))
	for _, p := range participants {
		pid := p.ID()
		if skipEmpty && pid == "" {
			continue
		}
		if !slices.Contains(pids, pid) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func toSyncStepMetas(steps []peerEnvelopeStep) ([]sessioncore.SyncStepMeta, error) {
	if len(steps) > maxSyncStepsCap {
		return nil, errors.New("agreement: peer sync steps exceed capacity")
	}
	out := make([]sessioncore.SyncStepMeta, len(steps))
	for i, st := range steps {
		out[i] = sessioncore.SyncStepMeta{
			RequestId:   st.RequestID,
			CommandHash: st.CommandHash,
			ResultHead:  st.ResultHead,
			ResultPhase: st.ResultPhase,
		}
	}
	return out, nil
}

func recordSyncStepCore(
	steps *[]peerEnvelopeStep,
	reqID, cmdHash string,
	envBytes []byte,
	resultHead, resultPhase string,
	allowBackfill bool,
) (changed bool, err error) {
	metas, err := toSyncStepMetas(*steps)
	if err != nil {
		return false, err
	}
	plan, ferr := sessioncore.TryPlanSyncStepUpsert(metas, cmdHash, resultHead, allowBackfill)
	if ferr != nil {
		return false, fmt.Errorf("agreement: sync step plan failed: %w", ferr)
	}
	switch plan.Action {
	case "backfill":
		idx := int(plan.StepIndex)
		if idx < 0 || idx >= len(*steps) {
			return false, errors.New("agreement: invalid backfill index")
		}
		(*steps)[idx].ResultHead = resultHead
		(*steps)[idx].ResultPhase = resultPhase
		return true, nil
	case "append":
		if len(*steps) >= maxSyncStepsCap {
			return false, errors.New("agreement: peer sync steps exceed capacity")
		}
		*steps = append(*steps, peerEnvelopeStep{
			RequestID:   reqID,
			CommandHash: cmdHash,
			Envelope:    bytes.Clone(envBytes),
			ResultHead:  resultHead,
			ResultPhase: resultPhase,
		})
		return true, nil
	default:
		return false, nil
	}
}

func markPeerAckCore(
	mode string,
	selfID, targetID, peerID string,
	participants []string,
	steps []peerEnvelopeStep,
	acked map[string]map[string]AckPayload,
	ack AckPayload,
	specDigest, curHead, curPhase string,
	hasFinalized bool,
) (changed bool, err error) {
	if len(participants) > maxSyncParticipantsCap {
		return false, adapter.ErrForeign
	}
	metas, err := toSyncStepMetas(steps)
	if err != nil {
		return false, adapter.ErrForeign
	}
	res, ferr := sessioncore.TryPlanMarkPeerAck(
		mode, selfID, targetID, peerID, participants, metas,
		ack.ProtocolID, ack.CommandHash, ack.ReceiptHead, ack.Phase,
		specDigest, curHead, curPhase, hasFinalized,
	)
	if ferr != nil {
		return false, adapter.ErrForeign
	}
	if !res.Ok {
		return false, mapSessionErr(res.Err, adapter.ErrForeign)
	}
	if res.Val.Ignore {
		return false, nil
	}
	if acked[peerID] == nil {
		acked[peerID] = make(map[string]AckPayload)
	}
	if res.Val.BackfillUpto >= 0 {
		limit := int(res.Val.BackfillUpto)
		if limit >= len(steps) {
			return false, adapter.ErrForeign
		}
		for i := 0; i <= limit; i++ {
			acked[peerID][steps[i].CommandHash] = ack
		}
	} else {
		acked[peerID][ack.CommandHash] = ack
	}
	return true, nil
}

func summarizeConvergenceCore(
	selfID string,
	participants []string,
	steps []peerEnvelopeStep,
	acked map[string]map[string]AckPayload,
) (map[string]PeerSyncSummary, error) {
	if len(steps) > maxSyncStepsCap {
		return nil, errors.New("agreement: peer sync steps exceed capacity")
	}
	res := make(map[string]PeerSyncSummary)
	for _, pid := range participants {
		if pid == selfID {
			continue
		}
		acks := acked[pid]
		stepAcks := make([]sessioncore.PeerStepAck, len(steps))
		for i, st := range steps {
			if ack, ok := acks[st.CommandHash]; ok {
				stepAcks[i] = sessioncore.PeerStepAck{
					Acked:       true,
					ReceiptHead: ack.ReceiptHead,
					Phase:       ack.Phase,
				}
			}
		}
		sum, err := sessioncore.TrySummarizePeerConvergence(stepAcks)
		if err != nil {
			return nil, fmt.Errorf("agreement: convergence summary failed: %w", err)
		}
		res[pid] = PeerSyncSummary{
			PeerID:         pid,
			ConfirmedHead:  sum.ConfirmedHead,
			ConfirmedPhase: sum.ConfirmedPhase,
			PendingSteps:   int(sum.PendingSteps),
			Converged:      sum.Converged,
		}
	}
	return res, nil
}

func filterPendingEnvelopesCore(
	participants []string,
	steps []peerEnvelopeStep,
	acked map[string]map[string]AckPayload,
	peerPublicID string,
	requestFilter string,
) ([][]byte, error) {
	isPart := slices.Contains(participants, peerPublicID)
	if !isPart {
		return nil, nil
	}
	if len(steps) > maxSyncStepsCap {
		return nil, errors.New("agreement: peer sync steps exceed capacity")
	}
	peerAcks := acked[peerPublicID]
	inSteps := make([]sessioncore.PendingStepIn, len(steps))
	for i, st := range steps {
		_, ok := peerAcks[st.CommandHash]
		inSteps[i] = sessioncore.PendingStepIn{
			RequestId: st.RequestID,
			Acked:     ok,
		}
	}
	res, ferr := sessioncore.TrySelectPendingStepIndices(true, requestFilter, inSteps)
	if ferr != nil {
		return nil, fmt.Errorf("agreement: pending envelope filter failed: %w", ferr)
	}
	if !res.Ok {
		return nil, errors.New("agreement: pending envelope capacity exceeded")
	}
	out := make([][]byte, 0, len(res.Val))
	for _, rawIdx := range res.Val {
		idx := int(rawIdx)
		if idx < 0 || idx >= len(steps) {
			return nil, errors.New("agreement: invalid pending step index")
		}
		out = append(out, bytes.Clone(steps[idx].Envelope))
	}
	return out, nil
}

func evalV3TimestampCore(mode string, requested, nowTS, freezeTS, maxBallotTS int64) (int64, error) {
	ts, err := sessioncore.TryEvalV3Timestamp(mode, requested, nowTS, freezeTS, maxBallotTS)
	if err != nil {
		return 0, fmt.Errorf("agreement: v3 timestamp policy failed: %w", err)
	}
	return ts, nil
}

func maxBallotCastAt(ballots []nex.TwoPhaseSealedBallot) int64 {
	var maxTS int64
	for _, b := range ballots {
		if b.CastAt > maxTS {
			maxTS = b.CastAt
		}
	}
	return maxTS
}

func toV3ProposalBriefs(props []nex.SignedOptionProposal) ([]sessioncore.V3ProposalBrief, error) {
	if len(props) > 256 {
		return nil, nex.ErrTwoPhaseFreezeMismatch
	}
	out := make([]sessioncore.V3ProposalBrief, len(props))
	for i, p := range props {
		out[i] = sessioncore.V3ProposalBrief{
			ProposalSeq: p.ProposalSeq,
			ProposerId:  p.ProposerID,
			OptionId:    p.Option.ID,
			ProposedAt:  p.ProposedAt,
			SigTag:      sigTag(p.Signature),
		}
	}
	return out, nil
}

func toV3AttestBriefs(attests []nex.TwoPhaseSignedAttest) ([]sessioncore.V3AttestBrief, error) {
	if len(attests) > 256 {
		return nil, nex.ErrAccordEvidence
	}
	out := make([]sessioncore.V3AttestBrief, len(attests))
	for i, a := range attests {
		out[i] = sessioncore.V3AttestBrief{
			EvidenceId: a.Payload.EvidenceID,
			Height:     a.Height,
			AttesterId: a.AttesterID,
			SigTag:     sigTag(a.Signature),
		}
	}
	return out, nil
}

func toV3BallotMetas(ballots []nex.TwoPhaseSealedBallot) ([]sessioncore.V3BallotMeta, error) {
	if len(ballots) > 256 {
		return nil, nex.ErrTwoPhaseTally
	}
	out := make([]sessioncore.V3BallotMeta, len(ballots))
	for i, b := range ballots {
		out[i] = sessioncore.V3BallotMeta{
			VoterId: b.VoterID,
			CastAt:  b.CastAt,
			SigTag:  sigTag(b.Signature),
		}
	}
	return out, nil
}

func toV3PartialMetas(partials []nex.TwoPhaseThresholdPartialDecryption) ([]sessioncore.V3PartialMeta, error) {
	if len(partials) > 128 {
		return nil, nex.ErrThresholdDuplicateShare
	}
	out := make([]sessioncore.V3PartialMeta, len(partials))
	for i, p := range partials {
		out[i] = sessioncore.V3PartialMeta{
			AuthorityIndex:  int64(p.AuthorityIndex),
			AuthorityActor:  p.AuthorityActor,
			AggregateDigest: p.AggregateDigest,
			SigTag:          sigTag(p.Signature),
		}
	}
	return out, nil
}

func headUpTo5(b []byte) []uint8 {
	if len(b) > 5 {
		return b[:5]
	}
	return b
}

func validateV3RecordUpsertCore(found bool, existingDigest, digest string) (idempotent bool, err error) {
	res, ferr := sessioncore.TryValidateV3RecordUpsert(found, existingDigest, digest)
	if ferr != nil {
		return false, adapter.ErrConflict
	}
	if !res.Ok {
		return false, mapSessionErr(res.Err, adapter.ErrConflict)
	}
	return res.Val, nil
}

func readStringListIndex(ps *peerSyncStore, key string) ([]string, error) {
	if ps == nil {
		return nil, nil
	}
	raw, err := ps.Read(key)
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

func addStringListIndex(ps *peerSyncStore, key, item string) error {
	if ps == nil {
		return nil
	}
	list, err := readStringListIndex(ps, key)
	if err != nil {
		return err
	}
	if slices.Contains(list, item) {
		return nil
	}
	list = append(list, item)
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return ps.Write(key, raw)
}
