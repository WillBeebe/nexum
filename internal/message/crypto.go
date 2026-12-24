package message

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/hex"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/message/internal/messagew5"
)

// Seal encrypts on the sender. Its fresh key must be durably stored locally
// before publishing the offer; it must not accompany the ciphertext to Nex.
func Seal(i Identity, recipient Public, text []byte, invitation string, now, expiry time.Time) (Offer, []byte, error) {
	return SealWithOptions(i, recipient, text, invitation, now, expiry, SendOptions{})
}

func SealWithOptions(i Identity, recipient Public, text []byte, invitation string, now, expiry time.Time, options SendOptions) (Offer, []byte, error) {
	p, err := i.Public()
	if err != nil {
		return Offer{}, nil, err
	}
	dec, ferr := messagew5.TryValidateSealInputs(
		int64(len(text)),
		utf8.Valid(text),
		recipient.Validate() == nil,
		options.KeySuite != "",
		int64(len(options.KeySuite)),
		boundedStr(options.KeySuite, 64),
	)
	if merr := mapMsgErr(dec, ferr); merr != nil {
		return Offer{}, nil, merr
	}
	id, key := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return Offer{}, nil, err
	}
	if _, err := rand.Read(key); err != nil {
		return Offer{}, nil, err
	}
	o := Offer{Terms: Terms{Kind: Kind, ID: hex.EncodeToString(id), Sender: p, Recipient: recipient,
		Invitation: invitation, CreatedAt: now.UTC(), ExpiresAt: expiry.UTC(), KeySuite: HPKESuite, ConversationID: options.ConversationID, ReplyTo: options.ReplyTo, ReplyChain: options.ReplyChain}}
	if o.Terms.ConversationID == "" {
		o.Terms.ConversationID = o.Terms.ID
	}
	o.Ciphertext, err = encrypt(key, text, wire("text", o.Terms))
	if err != nil {
		clear(key)
		return Offer{}, nil, err
	}
	o.Signature = sign(i, "offer", o.unsigned())
	if err = o.Verify(); err != nil {
		clear(key)
		return Offer{}, nil, err
	}
	return o, key, nil
}

// WrapKey releases a content key only against the intended recipient's signed
// acceptance. RFC 9180 HPKE (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 +
// AES-256-GCM) wraps the content key, bound to both identities, the exact
// envelope, and its acceptance. The relay sees only the HPKE encapsulated key
// and wrapped content key.
func WrapKey(i Identity, o Offer, d Decision, contentKey []byte) (Release, error) {
	p, err := i.Public()
	if err != nil {
		return Release{}, err
	}
	dec, ferr := messagew5.TryValidateWrapKeyPre(
		p.ID() == o.Terms.Sender.ID(),
		d.Verify(o) == nil,
		boundedStr(d.Action, 16),
		int64(len(o.Terms.KeySuite)),
		boundedStr(o.Terms.KeySuite, 64),
		int64(len(contentKey)),
	)
	if merr := mapMsgErr(dec, ferr); merr != nil {
		return Release{}, merr
	}
	// Refuse a damaged/mismatched local outbox key before releasing it.
	plain, err := decrypt(contentKey, o.Ciphertext, wire("text", o.Terms))
	if err != nil {
		return Release{}, err
	}
	clear(plain)
	ecdhPub, err := ecdh.X25519().NewPublicKey(o.Terms.Recipient.Encryption)
	if err != nil {
		return Release{}, err
	}
	public, err := hpke.NewDHKEMPublicKey(ecdhPub)
	if err != nil {
		return Release{}, err
	}
	enc, sender, err := hpke.NewSender(public, hpke.HKDFSHA256(), hpke.AES256GCM(), hpkeInfo(o, d))
	if err != nil {
		return Release{}, err
	}
	r := Release{EnvelopeHash: o.Hash(), AcceptanceHash: d.Hash(), Ephemeral: enc}
	r.WrappedKey, err = sender.Seal(r.context(), contentKey)
	if err != nil {
		return Release{}, err
	}
	r.Signature = sign(i, "release", r.unsigned())
	return r, r.Verify(o, d)
}

func Open(i Identity, r Record) ([]byte, error) {
	if err := r.Verify(); err != nil {
		return nil, err
	}
	p, err := i.Public()
	if err != nil {
		return nil, err
	}
	dec, ferr := messagew5.TryValidateOpenPre(
		true,
		p.ID() == r.Offer.Terms.Recipient.ID(),
		r.Release != nil,
		int64(len(r.Offer.Terms.KeySuite)),
		boundedStr(r.Offer.Terms.KeySuite, 64),
	)
	if merr := mapMsgErr(dec, ferr); merr != nil {
		return nil, merr
	}
	ecdhPriv, err := ecdh.X25519().NewPrivateKey(i.Encryption)
	if err != nil {
		return nil, err
	}
	private, err := hpke.NewDHKEMPrivateKey(ecdhPriv)
	if err != nil {
		return nil, err
	}
	recipient, err := hpke.NewRecipient(r.Release.Ephemeral, private, hpke.HKDFSHA256(), hpke.AES256GCM(), hpkeInfo(r.Offer, *r.Decision))
	if err != nil {
		return nil, err
	}
	key, err := recipient.Open(r.Release.context(), r.Release.WrappedKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return decrypt(key, r.Offer.Ciphertext, wire("text", r.Offer.Terms))
}

func (r Release) context() []byte {
	r.Signature, r.WrappedKey = nil, nil
	return wire("key-wrap", r)
}
func aead(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func encrypt(key, text, aad []byte) ([]byte, error) {
	gcm, err := aead(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, text, aad), nil
}
func decrypt(key, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := aead(key)
	if err != nil {
		return nil, err
	}
	dec, ferr := messagew5.TryValidateDecryptShape(int64(len(key)), int64(len(ciphertext)), int64(gcm.NonceSize()+gcm.Overhead()))
	if merr := mapMsgErr(dec, ferr); merr != nil {
		return nil, merr
	}
	return gcm.Open(nil, ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():], aad)
}

func hpkeInfo(o Offer, d Decision) []byte {
	return wire("hpke", []string{HPKESuite, o.Hash(), d.Hash()})
}
