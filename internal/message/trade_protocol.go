package message

import (
	"fmt"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/message/internal/messagew5"
)

type SendOptions struct {
	KeySuite       string `json:"key_suite,omitempty"`
	ConversationID string `json:"conversation_id,omitempty"`
	ReplyTo        string `json:"reply_to,omitempty"`
	// ReplyChain is the envelope hash of the message this one answers, when
	// the sender already holds it. It gives the conversation ordering
	// evidence the relay cannot forge: a gap or reorder in a drained
	// conversation is detectable against the committed chain. Optional and
	// backwards compatible.
	ReplyChain string `json:"reply_chain,omitempty"`
}

// ReplyChainHash is the expected ReplyChain value for replying to parent:
// its signed envelope hash.
func ReplyChainHash(parent Record) string { return parent.Offer.Hash() }

// TradeAudit is local recovery metadata. It is not a signed envelope field and
// it does not admit a competing trade successor.
type TradeAudit struct {
	TradeID     string `json:"trade_id"`
	AttemptID   string `json:"attempt_id"`
	HeadHash    string `json:"head_hash"`
	Disposition string `json:"disposition"`
	PriorTrade  string `json:"prior_trade,omitempty"`
}

// NewTradeAudit validates and builds local recovery metadata linking a fresh
// trade ID beside a blocked head without altering relay reservations.
func NewTradeAudit(nextTradeID string, prior TradeAudit) (TradeAudit, error) {
	dec, err := messagew5.TryValidateTradeAudit(
		int64(len(nextTradeID)), boundedStr(nextTradeID, 128),
		int64(len(prior.TradeID)), boundedStr(prior.TradeID, 128),
		int64(len(prior.AttemptID)), boundedStr(prior.AttemptID, 128),
		int64(len(prior.HeadHash)), int64(len(prior.Disposition)),
	)
	if merr := mapMsgErr(dec, err); merr != nil {
		return TradeAudit{}, merr
	}
	return TradeAudit{
		TradeID:     nextTradeID,
		AttemptID:   prior.AttemptID,
		HeadHash:    prior.HeadHash,
		Disposition: prior.Disposition,
		PriorTrade:  prior.TradeID,
	}, nil
}

// SealWithReleaseBy seals an offer whose signed terms also commit to a sender
// key-release deadline after recipient acceptance.
func SealWithReleaseBy(i Identity, recipient Public, text []byte, invitation string, now, expiry, releaseBy time.Time, options SendOptions) (Offer, []byte, error) {
	o, key, err := SealWithOptions(i, recipient, text, invitation, now, expiry, options)
	if err != nil {
		return Offer{}, nil, err
	}
	rb := releaseBy.UTC()
	o.Terms.ReleaseBy = &rb
	o.Ciphertext, err = encrypt(key, text, wire("text", o.Terms))
	if err != nil {
		clear(key)
		return Offer{}, nil, err
	}
	o.Signature = sign(i, "offer", o.unsigned())
	if err := o.Verify(); err != nil {
		clear(key)
		return Offer{}, nil, err
	}
	return o, key, nil
}

// VerifyConversationOrder checks that replies in one conversation form the
// chain their senders committed to: all records must share one non-empty
// ConversationID without duplicates, every ReplyTo must resolve within the
// conversation without cycles, and every ReplyChain must point at the exact
// parent record identified by ReplyTo (no gaps, splicing, or mismatches).
// Records are in drain order; out-of-order delivery is fine but a missing link
// or cross-conversation splice is not.
func VerifyConversationOrder(records []Record) error {
	if len(records) == 0 {
		return nil
	}
	if records[0].Offer.Terms.ConversationID == "" {
		return fmt.Errorf("message: conversation id required: %w", ErrInvalid)
	}
	if len(records) > 512 {
		return fmt.Errorf("message: conversation exceeds 512 records: %w", ErrInvalid)
	}
	metas := make([]messagew5.ConvRecordMeta, len(records))
	for i := range records {
		if err := records[i].Verify(); err != nil {
			return err
		}
		t := records[i].Offer.Terms
		metas[i] = messagew5.ConvRecordMeta{
			Verified:   true,
			ConvId:     t.ConversationID,
			OfferHash:  records[i].Offer.Hash(),
			Id:         t.ID,
			ReplyTo:    t.ReplyTo,
			ReplyChain: t.ReplyChain,
		}
	}
	out, err := messagew5.TryVerifyConversationOrder(metas)
	if err != nil {
		return fmt.Errorf("message: conversation verification failed: %w", ErrInvalid)
	}
	if out.Ok {
		return nil
	}
	switch out.ErrCode {
	case "conv_id_required":
		return fmt.Errorf("message: conversation id required: %w", ErrInvalid)
	case "conv_id_mismatch":
		return fmt.Errorf("message: conversation id mismatch: %w", ErrInvalid)
	case "dup_record":
		return fmt.Errorf("message: duplicate record %s: %w", out.Target, ErrInvalid)
	case "dup_id":
		return fmt.Errorf("message: duplicate message id %s: %w", out.Target, ErrInvalid)
	case "self_reply":
		return fmt.Errorf("message: self-reply %s: %w", out.Target, ErrInvalid)
	case "gap_reply_to":
		return fmt.Errorf("message: conversation gap: reply target %s missing", out.Target)
	case "cross_conv":
		return fmt.Errorf("message: cross-conversation reply target %s: %w", out.Target, ErrInvalid)
	case "chain_mismatch":
		return fmt.Errorf("message: reply chain %s does not match reply target %s: %w", out.Target, out.Aux, ErrInvalid)
	case "self_chain":
		return fmt.Errorf("message: self-reply chain %s: %w", out.Target, ErrInvalid)
	case "gap_reply_chain":
		return fmt.Errorf("message: conversation gap: reply chain %s missing", out.Target)
	case "reply_cycle":
		return fmt.Errorf("message: reply cycle involving %s: %w", out.Target, ErrInvalid)
	default:
		return ErrInvalid
	}
}
