package packetmux

import (
	"bytes"
	"github.com/WillBeebe/nexum/v3/nex"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	k, _ := nex.NewIdentity()
	p, _ := k.Public()
	s := map[string]Stream{"alpha": {nex.PacketKindAudit, []byte("a piece of work")}, "beta": {nex.PacketKindBundle, []byte("another")}}
	d, ps, e := Pack(k, s, 4, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if ps[0].StreamID == ps[1].StreamID || ps[0].StreamID != ps[2].StreamID {
		t.Fatal("missing interleave")
	}
	if _, e = New(p, d.ID(), d[:1]); e == nil {
		t.Fatal("omitted stream")
	}
	other, _ := nex.NewIdentity()
	q, _ := other.Public()
	if _, e = New(q, d.ID(), d); e == nil {
		t.Fatal("wrong authority")
	}
	r, e := New(p, d.ID(), d)
	if e != nil {
		t.Fatal(e)
	}
	bad := ps[0]
	bad.PayloadBytes = []byte("oops")
	if r.Accept(bad) == nil || r.Accept(ps[2]) == nil {
		t.Fatal("bad data or out of order")
	}
	for i, b := range ps {
		if _, e = r.ReadAll(); e != ErrIncomplete {
			t.Fatal("premature read")
		}
		if e = r.Accept(b); e != nil {
			t.Fatal(i, e)
		}
		if r.Accept(b) == nil {
			t.Fatal("replay")
		}
	}
	data, e := r.ReadAll()
	if e != nil || len(r.Missing()) != 0 {
		t.Fatal(e)
	}
	for k, p := range s {
		if !bytes.Equal(p.Body, data[k]) {
			t.Fatal(k)
		}
	}
	if _, _, e = Pack(k, s, 0, time.Now()); e == nil {
		t.Fatal("zero chunk")
	}
	if _, _, e = Pack(k, map[string]Stream{"a": {nex.PacketKindWork, make([]byte, MaxPackets+1)}}, 1, time.Now()); e == nil {
		t.Fatal("oversize")
	}
}
