package activity

import "testing"

func TestQueueBoundedImmutable(t *testing.T) {
	q := NewQueue(1)
	b := []byte{0, 255, 3}
	e := Event{Data: string(b), Kind: Chunk}
	if !q.TryPublish(e) || q.TryPublish(e) {
		t.Fatal("unbounded queue")
	}
	b[0] = 9
	if (<-q.Events()).Data != string([]byte{0, 255, 3}) {
		t.Fatal("mutable chunk")
	}
	if q.TryPublish(Event{Data: string(make([]byte, MaxChunk+1))}) {
		t.Fatal("unbounded event")
	}
}
