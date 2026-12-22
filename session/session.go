package session

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

// Session is the local native V3 ProtocolV3Store, AccordV3Store, adapter Outbox,
// and per-destination agreement-convergence store beside a handset profile.
// All stores hold signed Nexum V3 objects only. Speech and ciphertext stay out.
type Session struct {
	mu            sync.Mutex
	tenant        string
	identity      nex.Identity
	self          nex.Public
	agreementsDir string
	store         *nex.ProtocolV3Store
	accords       *nex.AccordV3Store
	box           *adapter.Outbox
	peerSync      *peerSyncStore
	handoffs      *peerSyncStore
	v3            *peerSyncStore
	publicLive    map[string]*nex.PublicAccordV3
	twoPhaseLive  map[string]*nex.TwoPhaseSealedAccord
	auth          *adapter.ProtocolAuthority
	accordAuth    *adapter.AccordAuthority
	heightFn      func() uint64
}

func Open(profile string, identity nex.Identity, tenant string) (*Session, error) {
	if strings.TrimSpace(profile) == "" {
		return nil, errors.New("agreement: persistent profile required")
	}
	if err := adapterID(tenant); err != nil {
		return nil, err
	}
	self, err := identity.Public()
	if err != nil {
		return nil, err
	}
	key, err := storageKey(profile + ".agreement-key")
	if err != nil {
		return nil, err
	}
	agreementsDir := profile + ".agreements"
	store, err := nex.OpenProtocolV3Store(agreementsDir, key)
	if err != nil {
		return nil, err
	}
	accords, err := nex.OpenAccordV3Store(profile+".accords", key)
	if err != nil {
		return nil, err
	}
	box, err := adapter.OpenOutbox(profile+".outbox", key)
	if err != nil {
		return nil, err
	}
	peerSync, err := openPeerSyncStore(profile+".peersync", key)
	if err != nil {
		return nil, err
	}
	handoffs, err := openPeerSyncStore(profile+".handoffs", key)
	if err != nil {
		return nil, err
	}
	v3Store, err := openPeerSyncStore(profile+".v3", key)
	if err != nil {
		return nil, err
	}
	sess := &Session{
		tenant:        tenant,
		identity:      identity,
		self:          self,
		agreementsDir: agreementsDir,
		store:         store,
		accords:       accords,
		box:           box,
		peerSync:      peerSync,
		handoffs:      handoffs,
		v3:            v3Store,
		publicLive:    make(map[string]*nex.PublicAccordV3),
		twoPhaseLive:  make(map[string]*nex.TwoPhaseSealedAccord),
		auth:          &adapter.ProtocolAuthority{Tenant: tenant, Store: store},
		accordAuth:    &adapter.AccordAuthority{Tenant: tenant, Store: accords},
	}
	sess.mu.Lock()
	err = sess.reconcileAllPeerSyncLocked()
	sess.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// SetHeight configures an authoritative host height source used when stamping
// V3 stage reports and terminal bindings.
func (s *Session) SetHeight(fn func() uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.heightFn = fn
}

// SetSoDContext configures the reconstructed TrustedSoDContextV3 enforced on
// local ProtocolV3Store and AccordV3Store verification.
func (s *Session) SetSoDContext(ctx nex.TrustedSoDContextV3) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auth.SoDContext = ctx
	s.accordAuth.SoDContext = ctx
	for _, acc := range s.publicLive {
		if acc != nil {
			acc.SetTrustedSoDContext(ctx)
		}
	}
	for _, acc := range s.twoPhaseLive {
		if acc != nil {
			acc.SetTrustedSoDContext(ctx)
		}
	}
}

func (s *Session) currentHeightLocked() uint64 {
	if s.heightFn != nil {
		if h := s.heightFn(); h > 0 {
			return h
		}
	}
	return 1
}

// Stats returns storage telemetry from the local nex.ProtocolV3Store.
func (s *Session) Stats() nex.StoreStats {
	if s == nil || s.store == nil {
		return nex.StoreStats{}
	}
	return s.store.Stats()
}

// StopAdmission durably stops new agreement admissions on this endpoint's outbox
// while still allowing reconciliation of already-staged commands.
func (s *Session) StopAdmission() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.box.StopAdmission()
}

// SealAdmission durably seals new agreement admissions at generation across restarts.
func (s *Session) SealAdmission(generation uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box.SealAdmission(generation)
}

// ResumeAdmission reopens agreement admission at or above the sealed generation.
func (s *Session) ResumeAdmission(generation uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box.ResumeAdmission(generation)
}

// AdmissionSealed reports the durable outbox admission gate state and generation.
func (s *Session) AdmissionSealed() (bool, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box.AdmissionSealed()
}

// OpenAgreement opens a native V3 two-party protocol between self (decider) and peer (worker).
func (s *Session) OpenAgreement(peer nex.Public, purpose, nonce string) (adapter.AuthenticatedResponse, []byte, error) {
	return s.OpenTerms(peer, nil, purpose, nonce, nil)
}

// OpenWithWitness opens a native V3 three-party protocol with a required independent witness.
func (s *Session) OpenWithWitness(peer, witness nex.Public, purpose, nonce string) (adapter.AuthenticatedResponse, []byte, error) {
	return s.OpenTerms(peer, &witness, purpose, nonce, nil)
}

// OpenTerms opens a native V3 two-party or three-party protocol with optional Terms.
func (s *Session) OpenTerms(peer nex.Public, witness *nex.Public, purpose, nonce string, terms *Terms) (adapter.AuthenticatedResponse, []byte, error) {
	var witnesses []nex.Public
	if witness != nil {
		witnesses = []nex.Public{*witness}
	}
	return s.OpenMultiWitnessTerms(peer, witnesses, purpose, nonce, terms)
}

// OpenMultiWitnessTerms opens a native V3 2-to-10-party protocol with 0..8 distinct
// independent witnesses and explicit Terms.
func (s *Session) OpenMultiWitnessTerms(peer nex.Public, witnesses []nex.Public, purpose, nonce string, terms *Terms) (adapter.AuthenticatedResponse, []byte, error) {
	if err := boundedText(purpose); err != nil || boundedText(nonce) != nil {
		return adapter.AuthenticatedResponse{}, nil, adapter.ErrItem
	}
	spec, err := MultiPartyWithTerms(s.self, peer, witnesses, purpose, nonce, terms)
	if err != nil {
		return adapter.AuthenticatedResponse{}, nil, err
	}
	return s.OpenSpecV3(spec)
}

// OpenSpecV3 opens an explicit validated native V3 ProtocolSpecV3 locally,
// enforcing durable admission sealing, nonce conflict rejection, and exact-spec
// idempotency on retries.
func (s *Session) OpenSpecV3(spec nex.ProtocolSpecV3) (adapter.AuthenticatedResponse, []byte, error) {
	if spec.Version == 0 {
		spec.Version = nex.ProtocolVersionV3
	}
	if spec.Version != nex.ProtocolVersionV3 {
		return adapter.AuthenticatedResponse{}, nil, nex.ErrProtocolV3Spec
	}
	if err := spec.Validate(); err != nil {
		return adapter.AuthenticatedResponse{}, nil, err
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return adapter.AuthenticatedResponse{}, nil, err
	}
	id := spec.ProtocolID
	if !participantV3(spec, s.self.ID()) {
		return adapter.AuthenticatedResponse{}, nil, adapter.ErrForeign
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sealed, _, gateErr := s.box.AdmissionSealed()
	if gateErr != nil {
		return adapter.AuthenticatedResponse{}, nil, gateErr
	}
	if sealed {
		if _, viewErr := s.store.View(id); errors.Is(viewErr, nex.ErrNotFound) {
			return adapter.AuthenticatedResponse{}, nil, adapter.ErrAdmissionStopped
		} else if viewErr != nil {
			return adapter.AuthenticatedResponse{}, nil, viewErr
		}
	}
	if spec.Nonce != "" {
		if err := s.checkAndBindNonceLocked(spec.Nonce, id); err != nil {
			return adapter.AuthenticatedResponse{}, nil, err
		}
	}
	got, err := s.store.Create(spec)
	if errors.Is(err, nex.ErrExists) {
		rawSpec, _, _, _, expErr := s.store.ExportSignedBytes(id)
		if expErr != nil {
			return adapter.AuthenticatedResponse{}, nil, expErr
		}
		wantRaw, encErr := nex.EncodeProtocolSpecV3Canonical(spec)
		if encErr != nil {
			return adapter.AuthenticatedResponse{}, nil, encErr
		}
		if !bytes.Equal(rawSpec, wantRaw) {
			return adapter.AuthenticatedResponse{}, nil, adapter.ErrConflict
		}
	} else if err != nil {
		return adapter.AuthenticatedResponse{}, nil, err
	} else if got != id {
		return adapter.AuthenticatedResponse{}, nil, adapter.ErrForeign
	}
	specCopy := spec
	raw, err := encode(Envelope{
		Kind:        kindOpen,
		ProtocolID:  id,
		SpecV3:      &specCopy,
		Sender:      s.self,
		CommandHash: specDigest,
	})
	if err != nil {
		return adapter.AuthenticatedResponse{}, nil, err
	}
	if err := s.recordSyncStepLocked(id, spec.Participants, "__open__", specDigest, raw, specDigest, "open"); err != nil {
		return adapter.AuthenticatedResponse{}, nil, err
	}
	resp, err := s.snapshot(id)
	return resp, raw, err
}

// ApplyInput is one structured native V3 protocol action. Request is stable
// across retries; a reused request returns the stored signed bytes without
// re-signing a new command.
type ApplyInput struct {
	ProtocolID  string
	Request     string
	Action      string // "report", "review", "transcript", "finalize", "ack"
	Destination string
	Stage       string
	ModelFamily string
	Summary     string
	Digest      string
	Outcome     nex.TaskOutcome
	// WorkOutcome sets TaskTerminalBindingV3.WorkOutcome on "finalize" (defaulted
	// from Outcome when empty). On "report", non-empty WorkOutcome is opt-in and
	// signs StageReport.WorkOutcome under nexum.wire/v3; leave empty in
	// mixed-version deployments because strict v3.7.0 readers reject the field.
	WorkOutcome         nex.WorkOutcome
	Disposition         string
	Reason              string
	Dissent             bool
	Severity            nex.ReviewSeverity
	Score               float64
	Assessment          string
	Method              string
	Claims              []string
	Inputs              []nex.NamedArtifact
	Artifacts           []nex.NamedArtifact
	IncompleteArtifacts []nex.NamedArtifact
	GoalID              string
	TaskID              string
	Generation          uint64
	Transcript          *nex.ProtocolV3Transcript
	Terminal            *nex.TaskTerminalBindingV3
	SoDProof            *nex.CausalSoDProofBundle
}

// Apply prepares a native V3 ProtocolCommandV3 at most once, persists exact
// signed bytes in the outbox, applies them to ProtocolV3Store, records the
// verified response, and tracks per-peer convergence obligations.
func (s *Session) Apply(in ApplyInput) (resp adapter.AuthenticatedResponse, envelope []byte, send bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.Action == "ack" {
		idx, verr := s.store.View(in.ProtocolID)
		if verr != nil {
			return adapter.AuthenticatedResponse{}, nil, false, verr
		}
		ps, perr := s.ensureProtocolSyncLocked(in.ProtocolID)
		if perr != nil {
			return adapter.AuthenticatedResponse{}, nil, false, perr
		}
		cmdHash := derivedProtocolHead(idx)
		if len(ps.Steps) > 0 {
			cmdHash = ps.Steps[len(ps.Steps)-1].CommandHash
		}
		ackEnv, aerr := s.buildSignedAckLocked(in.ProtocolID, cmdHash)
		if aerr != nil {
			return adapter.AuthenticatedResponse{}, nil, false, aerr
		}
		snap, serr := s.snapshot(in.ProtocolID)
		return snap, ackEnv, true, serr
	}
	existing, getErr := s.box.Get(s.tenant, in.Request)
	if getErr != nil && !errors.Is(getErr, adapter.ErrNotFound) {
		return adapter.AuthenticatedResponse{}, nil, false, getErr
	}
	if errors.Is(getErr, adapter.ErrNotFound) {
		if err = s.stage(in); err != nil {
			return adapter.AuthenticatedResponse{}, nil, false, err
		}
	} else {
		payload, decErr := adapter.DecodePayload(existing.Item.SignedObject)
		wantAction, okAction := expectedAdapterAction(in.Action)
		if decErr != nil || payload.Protocol == nil || existing.Item.AgreementID != in.ProtocolID || !okAction || payload.Protocol.Action != wantAction {
			return adapter.AuthenticatedResponse{}, nil, false, adapter.ErrConflict
		}
	}
	resp, envelope, err = s.finish(in.Request, true, true)
	if err != nil {
		return resp, nil, false, err
	}
	spec, _, _, serr := s.loadProtocolStateLocked(in.ProtocolID)
	if serr != nil {
		return resp, nil, false, serr
	}
	rec, rerr := s.box.Get(s.tenant, in.Request)
	if rerr != nil {
		return resp, nil, false, rerr
	}
	cmdHash := adapter.CommandHash(rec.Item.SignedObject)
	idx, verr := s.store.View(in.ProtocolID)
	if verr != nil {
		return resp, nil, false, verr
	}
	if syncErr := s.recordSyncStepLocked(in.ProtocolID, spec.Participants, in.Request, cmdHash, envelope, derivedProtocolHead(idx), idx.ProtocolPhase); syncErr != nil {
		return resp, nil, false, syncErr
	}
	unconverged, convErr := s.hasUnconvergedPeerLocked(in.ProtocolID, cmdHash)
	if convErr != nil {
		return resp, nil, false, convErr
	}
	send = existing.Status != adapter.StatusResolved || unconverged
	return resp, envelope, send, nil
}

// Reconcile resubmits the exact stored signed V3 bytes without re-staging.
func (s *Session) Reconcile(request string, force bool) (adapter.AuthenticatedResponse, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resp, envelope, err := s.finish(request, true, force)
	if err != nil {
		return resp, nil, err
	}
	rec, rerr := s.box.Get(s.tenant, request)
	if rerr != nil {
		return resp, nil, rerr
	}
	spec, _, _, serr := s.loadProtocolStateLocked(rec.Item.AgreementID)
	if serr != nil {
		return resp, nil, serr
	}
	cmdHash := adapter.CommandHash(rec.Item.SignedObject)
	idx, verr := s.store.View(rec.Item.AgreementID)
	if verr != nil {
		return resp, nil, verr
	}
	if syncErr := s.recordSyncStepLocked(rec.Item.AgreementID, spec.Participants, request, cmdHash, envelope, derivedProtocolHead(idx), idx.ProtocolPhase); syncErr != nil {
		return resp, nil, syncErr
	}
	return resp, envelope, nil
}

// applyWithoutRecord persists and applies the signed command without calling
// RecordVerified. Tests use it to simulate a crash between apply and recording.
func (s *Session) applyWithoutRecord(in ApplyInput) (adapter.AuthenticatedResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.box.Get(s.tenant, in.Request); errors.Is(err, adapter.ErrNotFound) {
		if err = s.stage(in); err != nil {
			return adapter.AuthenticatedResponse{}, err
		}
	} else if err != nil {
		return adapter.AuthenticatedResponse{}, err
	}
	return s.box.Reconcile(s.tenant, in.Request, s.auth)
}

func (s *Session) Due() ([]adapter.RecordedItem, error) {
	return s.box.Due(s.tenant)
}

// View returns the local native V3 ProtocolV3DerivedIndex and whether declared
// work was accepted (adapter.WorkSucceeded).
func (s *Session) View(id string) (nex.ProtocolV3DerivedIndex, bool, error) {
	idx, err := s.store.View(id)
	if err != nil {
		return nex.ProtocolV3DerivedIndex{}, false, err
	}
	return idx, adapter.WorkSucceeded(idx), nil
}

// ExportBundle exports the finalized offline-verifiable ProtocolV3EvidenceBundle.
func (s *Session) ExportBundle(id string) (nex.ProtocolV3EvidenceBundle, error) {
	return s.store.ExportBundle(id)
}

// Incoming applies an exact native V3 envelope. Foreign agreements, retired
// V1/V2 envelopes, and unauthorized commands fail closed.
func (s *Session) Incoming(plain []byte, sender nex.Public) error {
	_, _, err := s.IncomingWithAck(plain, sender)
	return err
}

// IncomingWithAck applies an incoming native V3 envelope and returns a signed
// kindAck envelope attesting the local store's resulting head and phase.
func (s *Session) IncomingWithAck(plain []byte, sender nex.Public) ([]byte, bool, error) {
	env, err := decode(plain)
	if err != nil {
		return nil, false, err
	}
	if env.Sender.ID() != sender.ID() {
		return nil, false, adapter.ErrForeign
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch env.Kind {
	case kindOpen:
		if err := s.incomingOpen(env, plain); err != nil {
			return nil, false, err
		}
		ackRaw, err := s.buildSignedAckLocked(env.ProtocolID, env.CommandHash)
		return ackRaw, false, err
	case kindApply:
		if err := s.incomingApply(env, plain); err != nil {
			return nil, false, err
		}
		ackRaw, err := s.buildSignedAckLocked(env.ProtocolID, env.CommandHash)
		return ackRaw, false, err
	case kindAck:
		return nil, true, s.incomingAckLocked(env)
	case kindPublicAccordOpen:
		ackRaw, err := s.incomingPublicAccordOpenLocked(env, plain)
		return ackRaw, false, err
	case kindPublicAccordBallot:
		ackRaw, err := s.incomingPublicAccordBallotLocked(env, plain)
		return ackRaw, false, err
	case kindPublicAccordVeto:
		ackRaw, err := s.incomingPublicAccordVetoLocked(env, plain)
		return ackRaw, false, err
	case kindAccordExport:
		ackRaw, err := s.incomingAccordExportLocked(env, plain)
		return ackRaw, false, err
	case kindHandoff:
		ackRaw, err := s.incomingHandoffLocked(env)
		return ackRaw, false, err
	case kindTwoPhaseOpen, kindTwoPhasePropose, kindTwoPhaseAttest, kindTwoPhaseFreeze,
		kindTwoPhaseBallot, kindTwoPhaseTally, kindTwoPhaseThresholdPartial,
		kindCausalSoD, kindStreamingReport:
		ackRaw, err := s.incomingV3Locked(env, plain)
		return ackRaw, false, err
	default:
		return nil, false, adapter.ErrForeign
	}
}

func (s *Session) incomingOpen(env Envelope, rawPlain []byte) error {
	if env.SpecV3 == nil || env.SpecV3.Version != nex.ProtocolVersionV3 {
		return adapter.ErrForeign
	}
	spec := *env.SpecV3
	if err := spec.Validate(); err != nil {
		return adapter.ErrForeign
	}
	specDigest, err := spec.Digest()
	if err != nil || specDigest != env.CommandHash || spec.ProtocolID != env.ProtocolID {
		return adapter.ErrForeign
	}
	if !participantV3(spec, s.self.ID()) || !participantV3(spec, env.Sender.ID()) {
		return adapter.ErrForeign
	}
	id, err := s.store.Create(spec)
	if errors.Is(err, nex.ErrExists) {
		rawSpec, _, _, _, expErr := s.store.ExportSignedBytes(env.ProtocolID)
		wantRaw, encErr := nex.EncodeProtocolSpecV3Canonical(spec)
		if expErr != nil || encErr != nil || !bytes.Equal(rawSpec, wantRaw) {
			return adapter.ErrForeign
		}
		id = env.ProtocolID
	} else if err != nil {
		return err
	} else if id != env.ProtocolID {
		return adapter.ErrForeign
	}
	if err := s.recordSyncStepLocked(id, spec.Participants, "__open__", env.CommandHash, rawPlain, specDigest, "open"); err != nil {
		return err
	}
	idx, verr := s.store.View(id)
	if verr != nil {
		return verr
	}
	return s.markPeerAckLocked(id, env.Sender.ID(), AckPayload{
		ProtocolID:  id,
		CommandHash: env.CommandHash,
		ReceiptHead: derivedProtocolHead(idx),
		Phase:       idx.ProtocolPhase,
	})
}

func (s *Session) incomingApply(env Envelope, _ []byte) error {
	payload, err := adapter.DecodePayload(env.Signed)
	if err != nil || payload.Kind != adapter.KindProtocol || payload.Protocol == nil {
		return adapter.ErrForeign
	}
	cmd := *payload.Protocol
	if adapterID(cmd.RequestID) != nil || adapter.CommandHash(env.Signed) != env.CommandHash || cmd.ProtocolID != env.ProtocolID {
		return adapter.ErrForeign
	}
	spec, _, _, err := s.loadProtocolStateLocked(env.ProtocolID)
	if err != nil {
		return adapter.ErrForeign
	}
	if !participantV3(spec, s.self.ID()) || !participantV3(spec, env.Sender.ID()) {
		return adapter.ErrForeign
	}
	signerID, ok := verifyCommandParticipantSigner(spec.Participants, cmd, payload.Signature)
	if !ok {
		return adapter.ErrForeign
	}
	item := adapter.OutboundItem{
		Version:      adapter.Version,
		Tenant:       s.tenant,
		AgreementID:  env.ProtocolID,
		OperationID:  cmd.RequestID,
		Kind:         adapter.KindProtocol,
		SignedObject: env.Signed,
		Destination:  "incoming",
	}
	if _, applyErr := s.auth.Apply(item); applyErr != nil {
		if errors.Is(applyErr, nex.ErrOperationConflict) {
			return adapter.ErrForeign
		}
		return applyErr
	}
	idx, verr := s.store.View(env.ProtocolID)
	if verr != nil {
		return verr
	}
	relayEnv, encErr := encode(Envelope{
		Kind:        kindApply,
		ProtocolID:  env.ProtocolID,
		Signed:      env.Signed,
		Sender:      s.self,
		CommandHash: env.CommandHash,
	})
	if encErr != nil {
		return encErr
	}
	if err := s.recordSyncStepLocked(env.ProtocolID, spec.Participants, cmd.RequestID, env.CommandHash, relayEnv, derivedProtocolHead(idx), idx.ProtocolPhase); err != nil {
		return err
	}
	ack := AckPayload{
		ProtocolID:  env.ProtocolID,
		CommandHash: env.CommandHash,
		ReceiptHead: derivedProtocolHead(idx),
		Phase:       idx.ProtocolPhase,
	}
	if err := s.markPeerAckLocked(env.ProtocolID, env.Sender.ID(), ack); err != nil {
		return err
	}
	if signerID != env.Sender.ID() && signerID != s.self.ID() {
		if err := s.markPeerAckLocked(env.ProtocolID, signerID, ack); err != nil {
			return err
		}
	}
	return nil
}

func expectedAdapterAction(action string) (adapter.ProtocolActionV3, bool) {
	switch action {
	case "report", "review", "transcript":
		return adapter.ProtocolActionTranscriptV3, true
	case "finalize":
		return adapter.ProtocolActionFinalizeV3, true
	default:
		return "", false
	}
}

func (s *Session) loadProtocolStateLocked(protocolID string) (nex.ProtocolSpecV3, nex.ProtocolV3Transcript, bool, error) {
	rawSpec, rawTr, rawTerm, _, err := s.store.ExportSignedBytes(protocolID)
	if err != nil {
		return nex.ProtocolSpecV3{}, nex.ProtocolV3Transcript{}, false, err
	}
	spec, err := nex.DecodeProtocolSpecV3Strict(rawSpec)
	if err != nil {
		return nex.ProtocolSpecV3{}, nex.ProtocolV3Transcript{}, false, err
	}
	tr := nex.ProtocolV3Transcript{ProtocolID: spec.ProtocolID}
	if len(rawTr) > 0 {
		tr, err = nex.DecodeProtocolV3TranscriptStrict(rawTr)
		if err != nil {
			return nex.ProtocolSpecV3{}, nex.ProtocolV3Transcript{}, false, err
		}
	}
	return spec, tr, len(rawTerm) > 0, nil
}

func (s *Session) stage(in ApplyInput) error {
	sealed, _, gateErr := s.box.AdmissionSealed()
	if gateErr != nil {
		return gateErr
	}
	if sealed {
		return adapter.ErrAdmissionStopped
	}
	if err := adapterID(in.Request); err != nil || adapterID(in.ProtocolID) != nil || adapterID(in.Destination) != nil {
		return adapter.ErrItem
	}
	if in.Outcome != "" {
		if err := nex.ValidateTaskOutcome(in.Outcome); err != nil {
			return fmt.Errorf("%w: %w", nex.ErrProtocolEvidence, err)
		}
	}
	if in.WorkOutcome != "" {
		if err := nex.ValidateWorkOutcome(in.WorkOutcome); err != nil {
			switch in.Action {
			case "finalize":
				return fmt.Errorf("%w: %w", nex.ErrTerminalBindingMismatch, err)
			case "report", "transcript":
				return fmt.Errorf("%w: %w", nex.ErrProtocolV3Transcript, err)
			default:
				return err
			}
		}
	}
	for _, field := range []string{in.Stage, in.ModelFamily, in.Summary, in.Reason, in.Assessment, in.Disposition, in.Method} {
		if field != "" && boundedText(field) != nil {
			return adapter.ErrItem
		}
	}
	for _, claim := range in.Claims {
		if boundedText(claim) != nil {
			return adapter.ErrItem
		}
	}
	for _, list := range [][]nex.NamedArtifact{in.Inputs, in.Artifacts, in.IncompleteArtifacts} {
		for _, a := range list {
			if boundedText(a.Name) != nil {
				return adapter.ErrItem
			}
		}
	}
	spec, tr, hasTerm, err := s.loadProtocolStateLocked(in.ProtocolID)
	if err != nil {
		return err
	}
	if !participantV3(spec, s.self.ID()) {
		return adapter.ErrForeign
	}
	if hasTerm {
		return nex.ErrProtocolV3Transition
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return err
	}

	var cmd adapter.ProtocolCommandV3
	switch in.Action {
	case "report":
		stSpec, err := findStageSpec(spec, in.Stage)
		if err != nil {
			return err
		}
		if len(stSpec.AllowedWorkers) > 0 && !slices.Contains(stSpec.AllowedWorkers, s.self.ID()) {
			return adapter.ErrForeign
		}
		summary := in.Summary
		if summary == "" {
			summary = in.Reason
		}
		if summary == "" {
			return nex.ErrProtocolEvidence
		}
		digest := in.Digest
		if digest == "" {
			if len(in.Artifacts) > 0 && in.Artifacts[0].Ref.Digest != "" {
				digest = in.Artifacts[0].Ref.Digest
			} else {
				digest = nex.Hash(summary + ":" + in.Request)
			}
		}
		modelFamily := in.ModelFamily
		if modelFamily == "" {
			modelFamily = "nexum-v3"
		}
		rep, err := nex.SignStageReport(s.identity, nex.StageReport{
			ProtocolID:  spec.ProtocolID,
			SpecDigest:  specDigest,
			StageID:     stSpec.ID,
			WorkerID:    s.self.ID(),
			ModelFamily: modelFamily,
			Digest:      digest,
			Summary:     summary,
			WorkOutcome: in.WorkOutcome,
			SubmittedAt: int64(s.currentHeightLocked()),
		})
		if err != nil {
			return err
		}
		status := nex.QuorumAccepted
		if stSpec.Quorum != nil {
			status = nex.QuorumPending
		}
		nextTr := cloneTranscriptV3(tr)
		upsertStageExecution(&nextTr, nex.StageExecution{
			StageID: stSpec.ID,
			Status:  status,
			Report:  &rep,
		})
		cmd = adapter.ProtocolCommandV3{
			WireGeneration: nex.WireGenerationV3,
			WireSchema:     nex.WireSchemaV3,
			WireKind:       nex.WireKindProtocolTranscriptV3,
			ProtocolID:     spec.ProtocolID,
			RequestID:      in.Request,
			Action:         adapter.ProtocolActionTranscriptV3,
			Transcript:     &nextTr,
			SoDProof:       in.SoDProof,
		}

	case "review":
		stSpec, err := findStageSpec(spec, in.Stage)
		if err != nil {
			return err
		}
		if len(stSpec.AllowedWitnesses) > 0 && !slices.Contains(stSpec.AllowedWitnesses, s.self.ID()) {
			return adapter.ErrForeign
		}
		if in.Assessment == "" {
			return nex.ErrProtocolEvidence
		}
		nextTr := cloneTranscriptV3(tr)
		seIdx := findStageExecIndex(nextTr.Stages, stSpec.ID)
		if seIdx < 0 || nextTr.Stages[seIdx].Report == nil {
			return nex.ErrProtocolEvidence
		}
		rep := nextTr.Stages[seIdx].Report
		if rep.WorkerID == s.self.ID() {
			return nex.ErrProtocolV3SoD
		}
		challenge, err := nex.ComputeReviewChallengeDigest(spec, stSpec.ID, rep.Digest)
		if err != nil {
			return err
		}
		approve := !in.Dissent
		sev := in.Severity
		if sev == "" {
			if approve {
				sev = nex.SeverityAdvisory
			} else {
				sev = nex.SeverityCritical
			}
		}
		score := in.Score
		if score == 0 {
			if approve {
				score = 0.95
			} else {
				score = 0.15
			}
		}
		modelFamily := in.ModelFamily
		if modelFamily == "" {
			modelFamily = "nexum-witness"
		}
		rev, err := nex.SignGradedReview(s.identity, nex.GradedReview{
			ProtocolID:      spec.ProtocolID,
			StageID:         stSpec.ID,
			TargetDigest:    rep.Digest,
			ReviewerID:      s.self.ID(),
			ModelFamily:     modelFamily,
			Severity:        sev,
			Approve:         approve,
			Score:           score,
			Assessment:      in.Assessment,
			ChallengeDigest: challenge,
		})
		if err != nil {
			return err
		}
		nextTr.Stages[seIdx].Reviews = append(nextTr.Stages[seIdx].Reviews, rev)
		policy := spec.ReviewPolicy
		if stSpec.ReviewPolicy != nil {
			policy = *stSpec.ReviewPolicy
		}
		if stSpec.Quorum != nil {
			eval, err := stSpec.Quorum.EvaluateQuorumWithContext(nextTr.Stages[seIdx].Reviews, policy, rep.ModelFamily)
			if err != nil {
				return err
			}
			nextTr.Stages[seIdx].Status = eval.Status
		} else {
			q := nex.WitnessQuorum{RequiredM: len(nextTr.Stages[seIdx].Reviews), TotalN: len(nextTr.Stages[seIdx].Reviews)}
			eval, err := q.EvaluateQuorumWithContext(nextTr.Stages[seIdx].Reviews, policy, rep.ModelFamily)
			if err != nil {
				return err
			}
			nextTr.Stages[seIdx].Status = eval.Status
		}
		cmd = adapter.ProtocolCommandV3{
			WireGeneration: nex.WireGenerationV3,
			WireSchema:     nex.WireSchemaV3,
			WireKind:       nex.WireKindProtocolTranscriptV3,
			ProtocolID:     spec.ProtocolID,
			RequestID:      in.Request,
			Action:         adapter.ProtocolActionTranscriptV3,
			Transcript:     &nextTr,
			SoDProof:       in.SoDProof,
		}

	case "transcript":
		if in.Transcript == nil {
			return nex.ErrProtocolV3Transcript
		}
		for _, se := range in.Transcript.Stages {
			if se.Report != nil && se.Report.WorkOutcome != "" {
				if err := nex.ValidateWorkOutcome(se.Report.WorkOutcome); err != nil {
					return fmt.Errorf("%w: %w", nex.ErrProtocolV3Transcript, err)
				}
			}
		}
		trCopy := cloneTranscriptV3(*in.Transcript)
		cmd = adapter.ProtocolCommandV3{
			WireGeneration: nex.WireGenerationV3,
			WireSchema:     nex.WireSchemaV3,
			WireKind:       nex.WireKindProtocolTranscriptV3,
			ProtocolID:     spec.ProtocolID,
			RequestID:      in.Request,
			Action:         adapter.ProtocolActionTranscriptV3,
			Transcript:     &trCopy,
			SoDProof:       in.SoDProof,
		}

	case "finalize":
		var signedTerm nex.TaskTerminalBindingV3
		if in.Terminal != nil {
			if err := nex.ValidateTerminalOutcome(in.Terminal.Outcome, in.Terminal.WorkOutcome); err != nil {
				if !errors.Is(err, nex.ErrTerminalBindingMismatch) {
					return fmt.Errorf("%w: %w", nex.ErrTerminalBindingMismatch, err)
				}
				return err
			}
			if in.Terminal.Outcome == nex.TaskAccepted {
				if err := validateAcceptedFinalizeStage(spec, tr, in.Terminal.SelectedStageID); err != nil {
					return err
				}
			}
			signedTerm = *in.Terminal
		} else {
			stSpec, err := findStageSpec(spec, in.Stage)
			if err != nil {
				return err
			}
			if len(stSpec.AllowedDeciders) > 0 && !slices.Contains(stSpec.AllowedDeciders, s.self.ID()) {
				return adapter.ErrForeign
			}
			trDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, tr)
			if err != nil {
				return err
			}
			outcome := in.Outcome
			if outcome == "" {
				outcome = nex.TaskAccepted
			}
			seIdx := findStageExecIndex(tr.Stages, stSpec.ID)
			var workerID, selectedStageID, selectedReportDigest string
			if seIdx >= 0 && tr.Stages[seIdx].Report != nil {
				workerID = tr.Stages[seIdx].Report.WorkerID
				selectedStageID = stSpec.ID
				selectedReportDigest = tr.Stages[seIdx].Report.Digest
			} else if len(stSpec.AllowedWorkers) > 0 {
				workerID = stSpec.AllowedWorkers[0]
			}
			goalID := in.GoalID
			if goalID == "" {
				goalID = nex.Hash("session-goal:" + spec.ProtocolID)
			}
			taskID := in.TaskID
			if taskID == "" {
				taskID = nex.Hash("session-task:" + spec.ProtocolID)
			}
			gen := in.Generation
			if gen == 0 {
				gen = 1
			}
			reason := in.Reason
			if reason == "" {
				reason = "finalize:" + in.Request
			}
			term := nex.TaskTerminalBindingV3{
				GoalID:               goalID,
				TaskID:               taskID,
				AuthorityID:          s.self.ID(),
				WorkerID:             workerID,
				ProtocolID:           spec.ProtocolID,
				SpecDigest:           specDigest,
				TranscriptDigest:     trDigest,
				Generation:           gen,
				FinalizedAtHeight:    s.currentHeightLocked(),
				SelectedStageID:      selectedStageID,
				SelectedReportDigest: selectedReportDigest,
				Outcome:              outcome,
				ReasonHash:           nex.Hash(reason),
			}
			switch outcome {
			case nex.TaskAccepted:
				if len(in.Artifacts) == 0 {
					return nex.ErrProtocolEvidence
				}
				if err := validateAcceptedFinalizeStage(spec, tr, stSpec.ID); err != nil {
					return err
				}
				term.ProtocolPhase = "complete"
				term.ResolutionOutcome = "accept"
				term.WorkOutcome = in.WorkOutcome
				if term.WorkOutcome == "" {
					term.WorkOutcome = nex.WorkCompleted
				}
				term.Disposition = in.Disposition
				if term.Disposition == "" {
					term.Disposition = nex.DispositionContinue
				}
				term.Manifest = buildEvidenceManifest(stSpec.ID, in)
				for _, a := range in.Artifacts {
					term.Artifacts = append(term.Artifacts, nex.TaskArtifact{Slot: a.Name, Digest: a.Ref.Digest})
				}
			case nex.TaskRejected:
				term.ProtocolPhase = "complete"
				term.ResolutionOutcome = "reject"
				term.WorkOutcome = in.WorkOutcome
				if term.WorkOutcome == "" {
					term.WorkOutcome = nex.WorkRejected
				}
				term.Disposition = in.Disposition
				if term.Disposition == "" {
					term.Disposition = nex.DispositionRetry
				}
				term.Manifest = buildEvidenceManifest(stSpec.ID, in)
				for _, a := range in.Artifacts {
					term.Artifacts = append(term.Artifacts, nex.TaskArtifact{Slot: a.Name, Digest: a.Ref.Digest})
				}
			case nex.TaskIncomplete:
				term.ProtocolPhase = "incomplete"
				term.ResolutionOutcome = "incomplete"
				term.WorkOutcome = in.WorkOutcome
				if term.WorkOutcome == "" {
					term.WorkOutcome = nex.WorkAttempted
				}
				incArts := in.IncompleteArtifacts
				if len(incArts) == 0 {
					incArts = in.Artifacts
				}
				term.IncompleteArtifacts = slices.Clone(incArts)
				for _, a := range incArts {
					term.Artifacts = append(term.Artifacts, nex.TaskArtifact{Slot: a.Name, Digest: a.Ref.Digest})
				}
			default:
				return nex.ErrProtocolEvidence
			}
			signedTerm, err = nex.SignTaskTerminalBindingV3(s.identity, term)
			if err != nil {
				return err
			}
		}
		authPub := s.self
		cmd = adapter.ProtocolCommandV3{
			WireGeneration: nex.WireGenerationV3,
			WireSchema:     nex.WireSchemaV3,
			WireKind:       nex.WireKindTaskTerminalBindingV3,
			ProtocolID:     spec.ProtocolID,
			RequestID:      in.Request,
			Action:         adapter.ProtocolActionFinalizeV3,
			Authority:      &authPub,
			Terminal:       &signedTerm,
			SoDProof:       in.SoDProof,
		}

	default:
		return nex.ErrProtocolPhase
	}

	sig, err := adapter.SignProtocolCommandV3(s.identity, cmd)
	if err != nil {
		return err
	}
	signed, err := adapter.EncodeProtocol(cmd, sig)
	if err != nil {
		return err
	}
	return s.box.Enqueue(adapter.OutboundItem{
		Version:      adapter.Version,
		Tenant:       s.tenant,
		AgreementID:  in.ProtocolID,
		OperationID:  in.Request,
		Kind:         adapter.KindProtocol,
		SignedObject: signed,
		Destination:  in.Destination,
	})
}

func validateAcceptedFinalizeStage(spec nex.ProtocolSpecV3, tr nex.ProtocolV3Transcript, stageID string) error {
	if stageID == "" {
		return fmt.Errorf("%w: accepted outcome requires selected_stage_id", nex.ErrTerminalBindingMismatch)
	}
	stSpec, err := findStageSpec(spec, stageID)
	if err != nil {
		return fmt.Errorf("%w: %w", nex.ErrTerminalBindingMismatch, err)
	}
	seIdx := findStageExecIndex(tr.Stages, stSpec.ID)
	if seIdx < 0 {
		return fmt.Errorf("%w: selected_stage_id %q was not executed in transcript", nex.ErrTerminalBindingMismatch, stSpec.ID)
	}
	se := tr.Stages[seIdx]
	hasReport := se.Report != nil
	hasWinner := se.Speculative != nil && se.Speculative.Winner != nil
	if !hasReport && !hasWinner {
		return fmt.Errorf("%w: accepted outcome requires stage report or speculative winner on %q", nex.ErrTerminalBindingMismatch, stSpec.ID)
	}
	var workerFamily string
	if se.Report != nil {
		workerFamily = se.Report.ModelFamily
		if se.Report.WorkOutcome != "" {
			if err := nex.ValidateTerminalOutcome(nex.TaskAccepted, se.Report.WorkOutcome); err != nil {
				return err
			}
		}
	}
	if se.Speculative != nil && se.Speculative.Winner != nil {
		for _, att := range se.Speculative.Attempts {
			if att.AttemptID == se.Speculative.Winner.AttemptID {
				workerFamily = att.ModelFamily
				break
			}
		}
	}
	policy := spec.ReviewPolicy
	if stSpec.ReviewPolicy != nil {
		policy = *stSpec.ReviewPolicy
	}
	var quorumStatus nex.QuorumStatus
	hasQuorumOrReviews := false
	if stSpec.Quorum != nil {
		eval, evalErr := stSpec.Quorum.EvaluateQuorumWithContext(se.Reviews, policy, workerFamily)
		if evalErr != nil {
			return fmt.Errorf("%w: %w", nex.ErrTerminalBindingMismatch, evalErr)
		}
		quorumStatus = eval.Status
		hasQuorumOrReviews = true
	} else if len(se.Reviews) > 0 {
		q := nex.WitnessQuorum{RequiredM: len(se.Reviews), TotalN: len(se.Reviews)}
		eval, evalErr := q.EvaluateQuorumWithContext(se.Reviews, policy, workerFamily)
		if evalErr != nil {
			return fmt.Errorf("%w: %w", nex.ErrTerminalBindingMismatch, evalErr)
		}
		quorumStatus = eval.Status
		hasQuorumOrReviews = true
	}
	if hasQuorumOrReviews {
		if se.Status != "" && se.Status != quorumStatus {
			return fmt.Errorf("%w: recorded stage status %q does not match evaluated status %q", nex.ErrTerminalBindingMismatch, se.Status, quorumStatus)
		}
		if quorumStatus != nex.QuorumAccepted {
			return fmt.Errorf("%w: accepted outcome conflicts with stage quorum status %q", nex.ErrTerminalBindingMismatch, quorumStatus)
		}
	} else if se.Status == nex.QuorumRejected {
		return fmt.Errorf("%w: accepted outcome conflicts with rejected witness quorum", nex.ErrTerminalBindingMismatch)
	}
	return nil
}

func buildEvidenceManifest(stageID string, in ApplyInput) *nex.EvidenceManifest {
	method := in.Method
	if method == "" {
		method = "method:" + stageID
	}
	var claims []string
	for _, c := range in.Claims {
		claims = append(claims, nex.Hash(c))
	}
	return &nex.EvidenceManifest{
		MethodHash: nex.Hash(method),
		Inputs:     slices.Clone(in.Inputs),
		Outputs:    slices.Clone(in.Artifacts),
		Claims:     claims,
	}
}

func (s *Session) finish(request string, record, force bool) (adapter.AuthenticatedResponse, []byte, error) {
	var (
		resp adapter.AuthenticatedResponse
		err  error
	)
	if force {
		resp, err = s.box.Reconcile(s.tenant, request, s.auth)
	} else {
		resp, err = s.box.ReconcileDue(s.tenant, request, s.auth)
	}
	if errors.Is(err, adapter.ErrNotDue) {
		return adapter.AuthenticatedResponse{}, nil, err
	}
	rec, getErr := s.box.Get(s.tenant, request)
	if getErr != nil {
		if err != nil {
			return resp, nil, err
		}
		return resp, nil, getErr
	}
	payload, decErr := adapter.DecodePayload(rec.Item.SignedObject)
	if decErr != nil || payload.Protocol == nil {
		return resp, nil, adapter.ErrForeign
	}
	if verifyErr := nex.Verify(s.self, adapter.DomainProtocolCommandV3, *payload.Protocol, payload.Signature); verifyErr != nil {
		return resp, nil, adapter.ErrForeign
	}
	raw, encErr := encode(Envelope{
		Kind:        kindApply,
		ProtocolID:  rec.Item.AgreementID,
		Signed:      rec.Item.SignedObject,
		Sender:      s.self,
		CommandHash: adapter.CommandHash(rec.Item.SignedObject),
	})
	if err != nil {
		if resp.Kind == "" && rec.Original != nil {
			resp = *rec.Original
		}
		return resp, nil, err
	}
	if encErr != nil {
		return resp, nil, encErr
	}
	if rec.Status == adapter.StatusResolved {
		if rec.Original != nil {
			resp = *rec.Original
		}
		return resp, raw, nil
	}
	if record && resp.Kind == adapter.ResultAgreement {
		if recErr := s.record(request, resp); recErr != nil {
			return resp, nil, recErr
		}
	}
	return resp, raw, nil
}

func (s *Session) record(request string, resp adapter.AuthenticatedResponse) error {
	if resp.RequestID == "" {
		resp.RequestID = request
	}
	return s.box.RecordVerified(s.tenant, request, resp, s.self, adapter.SignResponse(s.identity, resp))
}

func (s *Session) snapshot(id string) (adapter.AuthenticatedResponse, error) {
	idx, err := s.store.View(id)
	if err != nil {
		return adapter.AuthenticatedResponse{}, err
	}
	return adapter.AuthenticatedResponse{
		Version:     adapter.Version,
		Tenant:      s.tenant,
		AgreementID: id,
		Kind:        adapter.ResultAgreement,
		ReceiptHead: derivedProtocolHead(idx),
		Phase:       idx.ProtocolPhase,
		WorkOutcome: string(idx.Outcome),
	}, nil
}

func derivedProtocolHead(v nex.ProtocolV3DerivedIndex) string {
	if v.TerminalHead != "" {
		return v.TerminalHead
	}
	if v.TranscriptDigest != "" {
		return v.TranscriptDigest
	}
	return v.SpecDigest
}

func findStageSpec(spec nex.ProtocolSpecV3, stageID string) (nex.StageSpec, error) {
	if stageID == "" && len(spec.Stages) > 0 {
		return spec.Stages[0], nil
	}
	for _, st := range spec.Stages {
		if st.ID == stageID {
			return st, nil
		}
	}
	return nex.StageSpec{}, nex.ErrProtocolV3Stage
}

func findStageExecIndex(stages []nex.StageExecution, stageID string) int {
	for i := range stages {
		if stages[i].StageID == stageID {
			return i
		}
	}
	return -1
}

func upsertStageExecution(tr *nex.ProtocolV3Transcript, se nex.StageExecution) {
	idx := findStageExecIndex(tr.Stages, se.StageID)
	if idx >= 0 {
		tr.Stages[idx] = se
		return
	}
	tr.Stages = append(tr.Stages, se)
}

func cloneTranscriptV3(in nex.ProtocolV3Transcript) nex.ProtocolV3Transcript {
	out := nex.ProtocolV3Transcript{
		ProtocolID:  in.ProtocolID,
		Stages:      make([]nex.StageExecution, len(in.Stages)),
		Transitions: slices.Clone(in.Transitions),
	}
	for i, st := range in.Stages {
		cp := st
		if st.Report != nil {
			r := *st.Report
			r.Signature = bytes.Clone(st.Report.Signature)
			cp.Report = &r
		}
		cp.Reviews = slices.Clone(st.Reviews)
		out.Stages[i] = cp
	}
	return out
}

func participantV3(spec nex.ProtocolSpecV3, id string) bool {
	return publicSliceHasID(spec.Participants, id)
}

func verifyCommandParticipantSigner(participants []nex.Public, cmd adapter.ProtocolCommandV3, sig []byte) (string, bool) {
	for _, p := range participants {
		if nex.Verify(p, adapter.DomainProtocolCommandV3, cmd, sig) == nil {
			return p.ID(), true
		}
	}
	return "", false
}

func adapterID(id string) error {
	if len(id) < 1 || len(id) > 128 || strings.TrimSpace(id) != id || strings.ContainsAny(id, "/\\") {
		return adapter.ErrItem
	}
	return nil
}

func boundedText(s string) error {
	if s == "" || len(s) > 4096 {
		return adapter.ErrItem
	}
	for _, r := range s {
		if r < 32 || r == 127 || unicode.Is(unicode.Cs, r) {
			return adapter.ErrItem
		}
	}
	return nil
}

func storageKey(path string) ([]byte, error) {
	info, statErr := os.Lstat(path)
	if statErr == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
			return nil, adapter.ErrStorageKey
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(raw) != 32 {
			return nil, adapter.ErrStorageKey
		}
		return raw, nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err = f.Write(key); err != nil {
		return nil, err
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	return key, nil
}

func RandomNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
