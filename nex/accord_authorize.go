package nex

// VerifyAccordBundle replays an exported AccordBundle offline with zero private
// keys or store access, checking every signature, pinned evidence proof, guard,
// ballot, veto, and deterministic outcome against expectedAccordID and expectedHead.
func VerifyAccordBundle(bundle AccordBundle, expectedAccordID, expectedHead string) (AccordView, error) {
	a, err := replayAccordBundle(bundle, expectedAccordID, expectedHead)
	if err != nil {
		return AccordView{}, err
	}
	return a.View(), nil
}

func replayAccordBundle(bundle AccordBundle, expectedAccordID, expectedHead string) (*Accord, error) {
	return replayAccordBundleWithWorkers(bundle, expectedAccordID, expectedHead, 0)
}

func replayAccordBundleWithWorkers(bundle AccordBundle, expectedAccordID, expectedHead string, workers int) (*Accord, error) {
	if !protocolHash(expectedAccordID) || !protocolHash(expectedHead) {
		return nil, ErrAccordStale
	}
	if !validAccordBundleStrings(bundle) {
		return nil, ErrAccordSpec
	}
	a, err := NewAccord(bundle.Spec)
	if err != nil {
		return nil, err
	}
	if a.view.ID != expectedAccordID || len(bundle.Events) > int(bundle.Spec.MaxEvents) {
		return nil, ErrAccordStale
	}
	if a.spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier && len(bundle.Events) > 1 && workers != 1 {
		return replaySealedAccordBundle(a, bundle, expectedHead, workers)
	}
	for _, e := range bundle.Events {
		before := len(a.events)
		head, err := a.applyWithOptions(e.Command, e.Signature, e.Command.Height, workers, nil)
		if err != nil {
			return nil, err
		}
		if head != e.ReceiptHash || len(a.events) != before+1 {
			return nil, ErrAccordStale
		}
	}
	if a.view.Head != expectedHead {
		return nil, ErrAccordStale
	}
	return a, nil
}

// AuthorizeProtocolFromAccord verifies bundle offline, confirms it decided on a
// BindingProtocolSpec whose commitment matches spec, and constructs the Protocol.
func AuthorizeProtocolFromAccord(bundle AccordBundle, expectedAccordID, expectedHead string, spec ProtocolSpec) (*Protocol, AccordView, error) {
	view, err := VerifyAccordBundle(bundle, expectedAccordID, expectedHead)
	if err != nil {
		return nil, AccordView{}, err
	}
	if view.Phase != AccordPhaseDecided || view.Outcome == nil || view.Outcome.WinningBinding == nil ||
		view.Outcome.WinningBinding.Kind != BindingProtocolSpec || view.Outcome.WinningBinding.ProtocolSpec == nil {
		return nil, AccordView{}, ErrAccordBinding
	}
	if !validProtocolSpecStrings(spec) || spec.Version != ProtocolVersionV2 || spec.validate() != nil {
		return nil, AccordView{}, ErrAccordBinding
	}
	if Hash(spec) != view.Outcome.WinningCommitment {
		return nil, AccordView{}, ErrAccordBinding
	}
	p, err := NewProtocol(spec)
	if err != nil {
		return nil, AccordView{}, ErrAccordBinding
	}
	return p, view, nil
}

// CreateProtocolFromAccord verifies bundle offline and creates the decided v2
// ProtocolSpec inside store, propagating store errors such as ErrExists unchanged.
func CreateProtocolFromAccord(store *ProtocolStore, bundle AccordBundle, expectedAccordID, expectedHead string) (string, AccordView, error) {
	if store == nil {
		return "", AccordView{}, ErrAccordBinding
	}
	view, err := VerifyAccordBundle(bundle, expectedAccordID, expectedHead)
	if err != nil {
		return "", AccordView{}, err
	}
	if view.Phase != AccordPhaseDecided || view.Outcome == nil || view.Outcome.WinningBinding == nil ||
		view.Outcome.WinningBinding.Kind != BindingProtocolSpec || view.Outcome.WinningBinding.ProtocolSpec == nil {
		return "", AccordView{}, ErrAccordBinding
	}
	spec := cloneProtocolSpec(*view.Outcome.WinningBinding.ProtocolSpec)
	if !validProtocolSpecStrings(spec) || spec.Version != ProtocolVersionV2 || spec.validate() != nil {
		return "", AccordView{}, ErrAccordBinding
	}
	if Hash(spec) != view.Outcome.WinningCommitment {
		return "", AccordView{}, ErrAccordBinding
	}
	id, err := store.Create(spec)
	if err != nil {
		return "", AccordView{}, err
	}
	return id, view, nil
}

// AuthorizeTaskFromAccord verifies bundle offline and confirms it decided on a
// BindingTaskSpec whose exact TaskID matches task.
func AuthorizeTaskFromAccord(bundle AccordBundle, expectedAccordID, expectedHead string, task TaskSpec) (AccordView, error) {
	view, err := VerifyAccordBundle(bundle, expectedAccordID, expectedHead)
	if err != nil {
		return AccordView{}, err
	}
	if view.Phase != AccordPhaseDecided || view.Outcome == nil || view.Outcome.WinningBinding == nil ||
		view.Outcome.WinningBinding.Kind != BindingTaskSpec || view.Outcome.WinningBinding.TaskSpec == nil {
		return AccordView{}, ErrAccordBinding
	}
	if !validTaskSpecStrings(task) || !protocolHash(task.GoalID) || task.validate(task.GoalID) != nil {
		return AccordView{}, ErrAccordBinding
	}
	if task.ID() != view.Outcome.WinningCommitment {
		return AccordView{}, ErrAccordBinding
	}
	return view, nil
}

// AuthorizeDispositionFromAccord verifies bundle offline and confirms it decided
// on a BindingDisposition matching the exact (disposition, actionHash, parametersHash).
func AuthorizeDispositionFromAccord(bundle AccordBundle, expectedAccordID, expectedHead string, disposition, actionHash, parametersHash string) (AccordView, error) {
	view, err := VerifyAccordBundle(bundle, expectedAccordID, expectedHead)
	if err != nil {
		return AccordView{}, err
	}
	candidate := OptionBinding{
		Kind:           BindingDisposition,
		Disposition:    disposition,
		ActionHash:     actionHash,
		ParametersHash: parametersHash,
	}
	if err := authorizeDisposition(view, candidate); err != nil {
		return AccordView{}, err
	}
	return view, nil
}

func authorizeDisposition(view AccordView, candidate OptionBinding) error {
	if view.Phase != AccordPhaseDecided || view.Outcome == nil || view.Outcome.WinningBinding == nil ||
		view.Outcome.WinningBinding.Kind != BindingDisposition || candidate.Kind != BindingDisposition {
		return ErrAccordBinding
	}
	if commitment := candidate.Commitment(); commitment == "" || commitment != view.Outcome.WinningCommitment {
		return ErrAccordBinding
	}
	return nil
}
