package nex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/he"
	"github.com/WillBeebe/nexum/v3/internal/nexum"
	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

// Contract is owned by a trusted local adapter. In-process access on a single
// *Contract is serialized by an internal mutex; head compare-and-swap still
// governs competing commands. Signatures bind immutable terms and the current
// receipt head. Actual currency custody and cross-process identity admission
// remain application responsibilities.
type Contract struct {
	mu            sync.Mutex
	agreement     *nexum.Agreement
	terms         string
	buyer, seller Public
	agreed        bool
	consent       []ConsentEvent
	definition    Terms
}

// ConsentEvent is recorded consent. Agree followed by reject or expiry keeps
// the earlier consent. Agreed reports that historical fact. Phase reports
// the current lifecycle, including agreed only while the escrow is still locked.
type ConsentEvent struct {
	Action string
	Head   string
}
type Command struct{ Terms, Head, Action, Evidence string }

// Terms is the immutable agreement definition committed by Contract.ID.
// Buyer and Seller are public identity IDs. Spec is JSON, not executable code.
type Terms struct {
	Kind              string
	Buyer, Seller     string
	Amount            int64
	Spec              json.RawMessage
	Created, Deadline time.Time
}

// New opens a bilateral agreement with immutable terms and arms a
// 3072-bit (he.DefaultPaillierBits) sealed Paillier ledger.
func New(kind string, buyer, seller Public, amount int64, spec any, now, deadline time.Time) (*Contract, error) {
	kindOK := utf8.ValidString(kind) && !strings.ContainsRune(kind, 0)
	if !kindOK {
		return nil, errors.New("nex: agreement kind must be valid UTF-8 without NUL bytes")
	}
	if err := buyer.Validate(); err != nil {
		return nil, err
	}
	if err := seller.Validate(); err != nil {
		return nil, err
	}
	openCode, err := nexw5.TryValidateContractOpen(kindOK, buyer.ID(), seller.ID(), bytes.Equal(buyer.Signing, seller.Signing))
	if err != nil || openCode == 1 {
		return nil, errors.New("nex: agreement kind must be valid UTF-8 without NUL bytes")
	}
	if openCode == 2 {
		return nil, nexum.ErrSameParty
	}
	now = now.UTC()
	deadline = deadline.UTC()
	if _, err := now.MarshalJSON(); err != nil {
		return nil, fmt.Errorf("contract timestamp: %w", err)
	}
	if _, err := deadline.MarshalJSON(); err != nil {
		return nil, fmt.Errorf("contract deadline: %w", err)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, fmt.Errorf("contract specification: %w", err)
	}
	definition := Terms{kind, buyer.ID(), seller.ID(), amount, raw, now, deadline}
	if _, err := json.Marshal(definition); err != nil {
		return nil, fmt.Errorf("contract terms: %w", err)
	}
	id := Hash(definition)
	a, err := nexum.OpenAgreement(id, kind, nexum.Party(buyer.ID()), nexum.Party(seller.ID()), amount, nexum.Meter{MaxSteps: 128}, now)
	if err != nil {
		return nil, err
	}
	if err = a.SetDeadline(a.Buyer, deadline, now); err != nil {
		return nil, err
	}
	if err = a.StartSealed(he.DefaultPaillierBits); err != nil {
		return nil, err
	}
	// Own the key slices rather than retaining caller-mutable identity data.
	buyer = clonePublic(buyer)
	seller = clonePublic(seller)
	return &Contract{agreement: a, terms: id, buyer: buyer, seller: seller, definition: definition}, nil
}

func clonePublic(p Public) Public {
	p.Signing = append(p.Signing[:0:0], p.Signing...)
	p.Encryption = append(p.Encryption[:0:0], p.Encryption...)
	return p
}

func (c *Contract) ID() string {
	if c == nil {
		return ""
	}
	return c.terms
}

// Agreed reports that seller consent was recorded. Rejection and expiry do
// not erase that fact.
func (c *Contract) Agreed() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.agreed
}

// Phase is the current wrapper phase. It is derived from status plus whether
// consent is the latest open decision, not a second stored lifecycle.
func (c *Contract) Phase() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.agreement == nil {
		return ""
	}
	st := string(c.agreement.Status)
	if len(st) <= 32 {
		if phase, err := nexw5.TryContractPhase(true, st, c.agreed); err == nil {
			return phase
		}
	}
	return st
}

// ConsentHistory returns recorded consent events in order.
func (c *Contract) ConsentHistory() []ConsentEvent {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ConsentEvent(nil), c.consent...)
}

func (c *Contract) headLocked() string {
	if c == nil || c.agreement == nil || len(c.agreement.Receipts) == 0 {
		return ""
	}
	r := c.agreement.Receipts
	return r[len(r)-1].Hash
}

func (c *Contract) Command(action, evidence string) Command {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Command{c.terms, c.headLocked(), action, evidence}
}

func (c *Contract) Head() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.headLocked()
}

func (c *Contract) Status() nexum.Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.agreement.Status
}

func (c *Contract) VerifyReceipts() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.agreement.VerifyReceipts()
}

func (c *Contract) Apply(cmd Command, sig []byte, now time.Time) error {
	if c == nil {
		return errors.New("nex: nil contract")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := Verify(c.signer(cmd.Action), "contract", cmd, sig); err != nil {
		return err
	}
	return c.applyVerified(cmd, sig, now)
}

func (c *Contract) signer(action string) Public {
	if len(action) <= 32 {
		if isSeller, err := nexw5.TryContractSignerIsSeller(action); err == nil && isSeller {
			return c.seller
		}
	}
	return c.buyer
}

func (c *Contract) applyVerified(cmd Command, sig []byte, now time.Time) error {
	a := c.agreement
	safeAction := cmd.Action
	if len(safeAction) > 32 || !utf8.ValidString(safeAction) {
		safeAction = "__unknown__"
	}
	var status string
	var cSec, cNsec, dSec, dNsec int64
	if a != nil {
		status = string(a.Status)
		cSec, cNsec, dSec, dNsec = a.CreatedAt.Unix(), int64(a.CreatedAt.Nanosecond()), a.Deadline.Unix(), int64(a.Deadline.Nanosecond())
	}
	plan, err := nexw5.TryEvalContractApply(nexw5.ContractApplyReq{
		HasAgreement: a != nil, TermsMatch: cmd.Terms == c.terms, HeadMatch: cmd.Head == c.headLocked(),
		Action: safeAction, Status: status, Agreed: c.agreed, HasEvidence: cmd.Evidence != "",
		NowSec: now.Unix(), NowNsec: int64(now.Nanosecond()), CreatedSec: cSec, CreatedNsec: cNsec, DeadlineSec: dSec, DeadlineNsec: dNsec,
	})
	if err != nil {
		return fmt.Errorf("unknown command %q", cmd.Action)
	}
	if !plan.Ok {
		if plan.ErrMsg != "" {
			return errors.New(plan.ErrMsg)
		}
		return fmt.Errorf("unknown command %q", cmd.Action)
	}
	switch plan.OpCode {
	case 1:
		if err := a.Expire(a.Buyer, now); err != nil {
			return err
		}
		if plan.RecordConsent {
			c.consent = append(c.consent, ConsentEvent{Action: "expire", Head: c.headLocked()})
		}
		return nil
	case 2:
		return a.Apply(nexum.Move{Actor: a.Buyer, Action: "seal", Partial: a.Amount}, now)
	case 3:
		if err := a.Note(a.Seller, "evidence", "signed-consent:"+Hash(sig), now); err != nil {
			return err
		}
		c.agreed = plan.SetAgreed
		if plan.RecordConsent {
			c.consent = append(c.consent, ConsentEvent{Action: "agree", Head: c.headLocked()})
		}
		return nil
	case 4:
		return a.AcceptWithEvidence(a.Buyer, a.Seller, cmd.Evidence, now)
	case 5:
		if err := a.Apply(nexum.Move{Actor: a.Seller, Action: "reject"}, now); err != nil {
			return err
		}
		if plan.RecordConsent {
			c.consent = append(c.consent, ConsentEvent{Action: "reject", Head: c.headLocked()})
		}
		return nil
	default:
		return fmt.Errorf("unknown command %q", cmd.Action)
	}
}
func (c *Contract) rebuildConsent() {
	if c == nil || c.agreement == nil {
		return
	}
	c.consent = nil
	agreed := false
	receipts := c.agreement.Receipts
	for start := 0; start < len(receipts); start += 256 {
		end := min(start+256, len(receipts))
		chunk := make([]nexw5.ContractReceiptEntry, end-start)
		for i, r := range receipts[start:end] {
			act := r.Action
			if len(act) > 32 || !utf8.ValidString(act) {
				act = ""
			}
			chunk[i] = nexw5.ContractReceiptEntry{
				Action:                 act,
				IsSeller:               r.Actor == c.agreement.Seller,
				HasSignedConsentPrefix: strings.HasPrefix(r.Note, "signed-consent:"),
				Hash:                   r.Hash,
			}
		}
		res, err := nexw5.TryRebuildContractConsentChunk(agreed, chunk)
		if err != nil || !res.Ok {
			return
		}
		agreed = res.EndAgreed
		for _, ev := range res.Events {
			c.consent = append(c.consent, ConsentEvent{Action: ev.Action, Head: ev.Head})
		}
	}
}

func (c *Contract) Execute(i Identity, action, evidence string, now time.Time) error {
	cmd := c.Command(action, evidence)
	return c.Apply(cmd, Sign(i, "contract", cmd), now)
}
