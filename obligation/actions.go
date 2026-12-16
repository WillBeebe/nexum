package obligation

// apply is shared by verification and pre-signing. Never trust a caller's
// projection, proposed verdict, model label, membership or wall clock.
func (r *replay) apply(author string, a Action, id string) error {
	if a.Basis != "" {
		if (a.Kind != Pass && a.Kind != Fail) || a.Basis != r.Head {
			return ErrInvalid
		}
	}
	if a.Kind == Originate {
		if author == r.referee || !digest.MatchString(a.Terms) || a.Priority < 1 || a.Priority > 100 ||
			a.Duty != "" || a.Peer != "" || a.Evidence != "" {
			return ErrInvalid
		}
		if r.Costs[author] > 0 {
			return ErrCapacity
		}
		if a.Source != "" {
			key := [2]string{author, a.Source}
			if !digest.MatchString(a.Source) || r.sources[key] {
				return ErrInvalid
			}
			r.sources[key] = true
		}
		r.Duties[id] = Duty{ID: id, Source: a.Source, Owner: author, Creditor: author, Performer: author, Terms: a.Terms, Priority: a.Priority, Status: OpenDuty}
		return nil
	}
	if a.Priority != 0 || a.Source != "" || a.Terms != "" || !digest.MatchString(a.Duty) {
		return ErrInvalid
	}
	switch a.Kind {
	case Delegate, Transfer:
		if _, ok := r.keys[a.Peer]; !ok || a.Peer == author || a.Peer == r.referee || a.Evidence != "" {
			return ErrInvalid
		}
	case Deliver, Repair, Pass, Fail, Withdraw, Forgive, Abandon, Forfeit:
		if a.Peer != "" || !digest.MatchString(a.Evidence) {
			return ErrInvalid
		}
	default:
		if a.Evidence != "" || a.Peer != "" {
			return ErrInvalid
		}
	}
	if a.Kind == Forfeit {
		c, ok := r.Charges[a.Duty]
		if !ok || author != r.referee || c.Spent != "" || r.spent[a.Evidence] {
			return ErrInvalid
		}
		c.Spent = a.Evidence
		r.Charges[a.Duty] = c
		r.spent[a.Evidence] = true
		r.Costs[c.Debtor]--
		return nil
	}
	d, ok := r.Duties[a.Duty]
	if !ok || d.Closed() {
		return ErrInvalid
	}
	rel := Pair{d.Creditor, d.Performer}
	stats := r.Relations[rel]
	switch a.Kind {
	case Delegate, Transfer:
		// A third party may volunteer by signing Assume. Until all parties
		// consent, a transfer changes neither liability nor the original terms.
		if !d.CanWork() || author != d.Owner || a.Peer == d.Creditor {
			return ErrInvalid
		}
		if a.Kind == Delegate && (d.Performer != author || d.Status != OpenDuty) {
			return ErrInvalid
		}
		// An outstanding third-party mandate must be recalled or transferred
		// to that very performer. Do not silently displace a delegated worker.
		if d.Performer != author && a.Peer != d.Performer {
			return ErrInvalid
		}
		d.Proposal, d.Candidate = a.Kind, a.Peer
	case Accept:
		if d.Proposal != Delegate || d.Candidate != author {
			return ErrInvalid
		}
		if r.Costs[author] > 0 {
			return ErrCapacity
		}
		d.Performer = author
		d.clear()
		rel = Pair{d.Creditor, author}
		stats = r.Relations[rel]
		stats.Delegated++
	case Assume:
		if d.Proposal != Transfer || d.Assumed || d.Candidate != author {
			return ErrInvalid
		}
		if r.Costs[author] > 0 {
			return ErrCapacity
		}
		d.Assumed = true
	case Release:
		if author != d.Creditor || d.Proposal != Transfer || !d.Assumed {
			return ErrInvalid
		}
		if r.Costs[d.Candidate] > 0 {
			return ErrCapacity
		}
		d.Owner, d.Performer = d.Candidate, d.Candidate
		d.Transfers++
		d.clear()
	case Cancel, Decline:
		if d.Proposal == "" {
			return ErrInvalid
		}
		if a.Kind == Cancel && author != d.Owner || a.Kind == Decline && author != d.Candidate && author != d.Creditor {
			return ErrInvalid
		}
		d.clear()
	case Recall:
		if author != d.Owner || !d.CanWork() || d.Performer == d.Owner {
			return ErrInvalid
		}
		d.Performer = d.Owner
	case Deliver, Repair:
		if author != d.Performer || !d.CanWork() || (a.Kind == Repair) != (d.Status == Broken) {
			return ErrInvalid
		}
		if a.Kind == Repair {
			if r.Costs[author] > 0 {
				return ErrCapacity
			}
			if r.deliveries[[2]string{d.ID, a.Evidence}] {
				return ErrInvalid
			}
			d.Attempts++
		}
		r.deliveries[[2]string{d.ID, a.Evidence}] = true
		d.Delivery, d.Status, d.Review, d.Assessment = a.Evidence, Delivered, "", ""
	case Withdraw:
		if author != d.Performer || !d.CanWork() || author == d.Creditor || d.Status != OpenDuty {
			return ErrInvalid
		}
		d.Status = Broken
		d.Failures++
		stats.Withdrawn++
	case Confirm, Dispute:
		if d.Status != Delivered || d.Creditor != author {
			return ErrInvalid
		}
		d.Review, d.Status = a.Kind, Reviewed
		if r.referee == "" {
			d.settle(a.Kind == Confirm, &stats)
		}
	case Pass, Fail:
		if author != r.referee || d.Status != Reviewed {
			return ErrInvalid
		}
		if a.Basis != "" && a.Evidence != assessmentEvidence(r.id, a.Basis, d, a.Kind) {
			return ErrInvalid
		}
		d.Assessment = a.Evidence
		d.settle(a.Kind == Pass, &stats)
		if a.Kind == Fail && d.Review == Confirm {
			stats.FalseConfirmations++
			r.Costs[d.Creditor]++
			r.Charges[id] = Charge{Duty: d.ID, Debtor: d.Creditor}
		}
	case Forgive:
		if author != d.Creditor || !d.CanWork() || d.Owner == d.Creditor && d.Performer == d.Creditor {
			return ErrInvalid
		}
		d.Status = Forgiven
		stats.Forgiven++
	case Abandon:
		if author != d.Creditor || author != d.Owner || author != d.Performer || !d.CanWork() {
			return ErrInvalid
		}
		d.Status = Abandoned
	default:
		return ErrInvalid
	}
	if stats != (Relationship{}) {
		r.Relations[rel] = stats
	}
	r.Duties[d.ID] = d
	return nil
}

func (d *Duty) clear() { d.Proposal, d.Candidate, d.Assumed = "", "", false }
func (d *Duty) settle(pass bool, stats *Relationship) {
	if pass {
		d.Status = Completed
		stats.Completed++
		if d.Failures != 0 {
			stats.Repaired++
		}
	} else {
		d.Status = Broken
		d.Failures++
		stats.Failed++
	}
}
