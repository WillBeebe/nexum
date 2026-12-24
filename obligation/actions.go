package obligation

import (
	"github.com/WillBeebe/nexum/v3/obligation/internal/obligationcore"
)

func actionToCore(a Action) obligationcore.ActionSpec {
	return obligationcore.ActionSpec{
		Kind: a.Kind, Duty: a.Duty, Peer: a.Peer, Terms: a.Terms,
		Evidence: a.Evidence, Priority: int64(a.Priority), Source: a.Source, Basis: a.Basis,
	}
}

func dutyToCore(d Duty) obligationcore.DutySpec {
	return obligationcore.DutySpec{
		Id: d.ID, Owner: d.Owner, Creditor: d.Creditor, Performer: d.Performer,
		Terms: d.Terms, Status: d.Status, Source: d.Source, Priority: int64(d.Priority),
		Proposal: d.Proposal, Candidate: d.Candidate, Assumed: d.Assumed,
		Delivery: d.Delivery, Review: d.Review, Assessment: d.Assessment,
		Failures: int64(d.Failures), Attempts: int64(d.Attempts), Transfers: int64(d.Transfers),
	}
}

func dutyFromCore(d obligationcore.DutySpec) Duty {
	return Duty{
		ID: d.Id, Owner: d.Owner, Creditor: d.Creditor, Performer: d.Performer,
		Terms: d.Terms, Status: d.Status, Source: d.Source, Priority: int(d.Priority),
		Proposal: d.Proposal, Candidate: d.Candidate, Assumed: d.Assumed,
		Delivery: d.Delivery, Review: d.Review, Assessment: d.Assessment,
		Failures: int(d.Failures), Attempts: int(d.Attempts), Transfers: int(d.Transfers),
	}
}

func (r *replay) apply(author string, a Action, id string) error {
	_, peerInKeys := r.keys[a.Peer]
	charge, chargeFound := r.Charges[a.Duty]
	d, dutyFound := r.Duties[a.Duty]
	var assessMatches bool
	if dutyFound && a.Basis != "" {
		assessMatches = a.Evidence == assessmentEvidence(r.id, a.Basis, d, a.Kind)
	}
	ctx := obligationcore.ApplyActionCtx{
		Author:            author,
		EntryId:           id,
		Head:              r.Head,
		Referee:           r.referee,
		AuthorCost:        int64(r.Costs[author]),
		SourceUsed:        r.sources[[2]string{author, a.Source}],
		PeerInKeys:        peerInKeys,
		ChargeFound:       chargeFound,
		ChargeSpent:       charge.Spent,
		SpentUsed:         r.spent[a.Evidence],
		DutyFound:         dutyFound,
		Duty:              dutyToCore(d),
		CandidateCost:     int64(r.Costs[d.Candidate]),
		DeliveryUsed:      r.deliveries[[2]string{d.ID, a.Evidence}],
		AssessmentMatches: assessMatches,
	}
	res, err := obligationcore.TryPlanDutyAction(actionToCore(a), ctx)
	if err != nil {
		return ErrInvalid
	}
	if !res.Ok {
		return mapOblErr(res.Err)
	}
	plan := res.Val
	switch plan.Mode {
	case 1:
		if plan.MarkSource {
			r.sources[[2]string{author, a.Source}] = true
		}
		r.Duties[id] = dutyFromCore(plan.Duty)
	case 2:
		charge.Spent = a.Evidence
		r.Charges[a.Duty] = charge
		r.spent[a.Evidence] = true
		r.Costs[charge.Debtor]--
	case 3:
		nd := dutyFromCore(plan.Duty)
		if plan.MarkDelivery {
			r.deliveries[[2]string{nd.ID, a.Evidence}] = true
		}
		if plan.AddCharge {
			r.Charges[id] = Charge{Duty: nd.ID, Debtor: nd.Creditor}
		}
		if plan.IncCreditorCost {
			r.Costs[nd.Creditor]++
		}
		rd := plan.RelDelta
		delta := Relationship{
			Delegated: int(rd.Delegated), Withdrawn: int(rd.Withdrawn), Failed: int(rd.Failed),
			Completed: int(rd.Completed), Repaired: int(rd.Repaired), Forgiven: int(rd.Forgiven),
			FalseConfirmations: int(rd.FalseConfirmations),
		}
		if delta != (Relationship{}) {
			rel := Pair{plan.RelCreditor, plan.RelPerformer}
			stats := r.Relations[rel]
			stats.Delegated += delta.Delegated
			stats.Withdrawn += delta.Withdrawn
			stats.Failed += delta.Failed
			stats.Completed += delta.Completed
			stats.Repaired += delta.Repaired
			stats.Forgiven += delta.Forgiven
			stats.FalseConfirmations += delta.FalseConfirmations
			r.Relations[rel] = stats
		}
		r.Duties[nd.ID] = nd
	}
	return nil
}
