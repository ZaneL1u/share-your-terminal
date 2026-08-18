package metrics

import (
	"errors"
	"net"
	"testing"
	"time"
)

type partialConn struct{ net.Conn }

func (partialConn) Read(p []byte) (int, error) {
	copy(p, "abc")
	return 3, errors.New("synthetic read")
}
func (partialConn) Write(p []byte) (int, error) { return min(2, len(p)), errors.New("synthetic write") }
func TestConnPartialErrorBytes(t *testing.T) {
	var c Counter
	e := c.Begin(1, time.Now())
	a := Conn{Conn: partialConn{}, Epoch: e}
	b := Conn{Conn: partialConn{}, Epoch: e}
	p := make([]byte, 10)
	_, _ = a.Read(p)
	_, _ = b.Read(p)
	_, _ = a.Write(p)
	s := c.Snapshot(time.Now())
	if s.Received != 6 || s.Sent != 2 {
		t.Fatal(s)
	}
}
