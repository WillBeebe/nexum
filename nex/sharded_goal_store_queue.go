package nex

type readyRingQueue struct {
	buf   []uint32
	head  int
	count int
}

func (q *readyRingQueue) push(slot uint32) {
	if q.count == len(q.buf) {
		newCap := 64
		if len(q.buf) > 0 {
			newCap = len(q.buf) * 2
		}
		next := make([]uint32, newCap)
		if q.count > 0 {
			first := len(q.buf) - q.head
			if first > q.count {
				first = q.count
			}
			copy(next, q.buf[q.head:q.head+first])
			if first < q.count {
				copy(next[first:], q.buf[:q.count-first])
			}
		}
		q.buf = next
		q.head = 0
	}
	tail := (q.head + q.count) % len(q.buf)
	q.buf[tail] = slot
	q.count++
}

func (q *readyRingQueue) peekReady(n int, isReady func(uint32) bool) (picked []uint32, consumed int) {
	if n <= 0 || q.count == 0 {
		return nil, 0
	}
	capHint := n
	if capHint > q.count {
		capHint = q.count
	}
	picked = make([]uint32, 0, capHint)
	for i := 0; i < q.count && len(picked) < n; i++ {
		idx := (q.head + i) % len(q.buf)
		slot := q.buf[idx]
		consumed++
		if isReady(slot) {
			picked = append(picked, slot)
		}
	}
	return picked, consumed
}

func (q *readyRingQueue) discard(consumed int) {
	if consumed <= 0 {
		return
	}
	if consumed > q.count {
		consumed = q.count
	}
	if len(q.buf) > 0 {
		q.head = (q.head + consumed) % len(q.buf)
	}
	q.count -= consumed
	if q.count == 0 {
		q.buf = nil
		q.head = 0
		return
	}
	if len(q.buf) > 256 && q.count <= len(q.buf)/4 {
		newCap := 64
		for newCap < q.count*2 {
			newCap *= 2
		}
		if newCap < len(q.buf) {
			next := make([]uint32, newCap)
			first := len(q.buf) - q.head
			if first > q.count {
				first = q.count
			}
			copy(next, q.buf[q.head:q.head+first])
			if first < q.count {
				copy(next[first:], q.buf[:q.count-first])
			}
			q.buf = next
			q.head = 0
		}
	}
}

func (q *readyRingQueue) remap(oldToNew []uint32, isReady func(uint32) bool) {
	if q.count == 0 {
		q.buf = nil
		q.head = 0
		return
	}
	live := 0
	for i := 0; i < q.count; i++ {
		oldSlot := q.buf[(q.head+i)%len(q.buf)]
		if isReady(oldSlot) && int(oldSlot) < len(oldToNew) && oldToNew[oldSlot] != invalidActiveSlot {
			live++
		}
	}
	if live == 0 {
		q.buf = nil
		q.head = 0
		q.count = 0
		return
	}
	newCap := 64
	for newCap < live*2 {
		newCap *= 2
	}
	next := make([]uint32, newCap)
	w := 0
	for i := 0; i < q.count; i++ {
		oldSlot := q.buf[(q.head+i)%len(q.buf)]
		if isReady(oldSlot) && int(oldSlot) < len(oldToNew) && oldToNew[oldSlot] != invalidActiveSlot {
			next[w] = oldToNew[oldSlot]
			w++
		}
	}
	q.buf = next
	q.head = 0
	q.count = w
}

func (q *readyRingQueue) reset() {
	q.buf = nil
	q.head = 0
	q.count = 0
}
