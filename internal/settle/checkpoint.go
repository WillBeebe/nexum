package settle

import (
	"errors"
	"math/big"

	"github.com/WillBeebe/nexum/v3/internal/he"
	"github.com/WillBeebe/nexum/v3/internal/settle/internal/settlew5"
)

// PrivateState contains secrets. Persist only inside an authenticated encrypted
// checkpoint; blinding factors are as sensitive as the local key.
type PrivateState struct {
	Key        he.PrivateState
	Randomness [][]byte
}

func (l *EncryptedLedger) PrivateState() PrivateState {
	s := PrivateState{Key: l.p.PrivateState(), Randomness: make([][]byte, len(l.rs))}
	for i, r := range l.rs {
		s.Randomness[i] = r.Bytes()
	}
	return s
}

func RestorePrivate(s PrivateState) (*EncryptedLedger, error) {
	p, err := he.RestorePrivate(s.Key)
	if err != nil {
		return nil, err
	}
	var shapes []settlew5.RandShape
	if len(s.Randomness) <= 128 {
		shapes = make([]settlew5.RandShape, len(s.Randomness))
		for i, b := range s.Randomness {
			var fb uint8
			if len(b) > 0 {
				fb = b[0]
			}
			shapes[i] = settlew5.RandShape{Length: int64(len(b)), FirstByte: fb}
		}
	}
	dec, werr := settlew5.TryValidateCheckpointRestore(int64(len(s.Key.N)), int64(len(s.Randomness)), shapes)
	if werr != nil {
		return nil, errors.New("settle: invalid checkpoint randomness")
	}
	if !dec.Ok {
		if dec.ErrCode == "too_many_locks" {
			return nil, errors.New("settle: too many checkpoint locks")
		}
		return nil, errors.New("settle: invalid checkpoint randomness")
	}
	l := &EncryptedLedger{p: p}
	n := p.N()
	for _, b := range s.Randomness {
		r := new(big.Int).SetBytes(b)
		gcdEq1 := new(big.Int).GCD(nil, nil, r, n).Cmp(big.NewInt(1)) == 0
		udec, uerr := settlew5.TryValidateCheckpointUnit(int64(r.Sign()), int64(r.Cmp(n)), gcdEq1)
		if uerr != nil || !udec.Ok {
			return nil, errors.New("settle: invalid checkpoint randomness")
		}
		l.rs = append(l.rs, r)
	}
	return l, nil
}
