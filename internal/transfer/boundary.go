// Package transfer serves explicitly requested target-local SFTP operations.
package transfer

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const ChunkSize = 64 << 10
const MaxPacket = ChunkSize + 8192
const MaxHandles = 64

var ErrBoundary = errors.New("SFTP request boundary")

// ValidateRequest checks resource-bearing framing before the maintained library
// parses it. Other protocol semantics remain the library's responsibility.
func ValidateRequest(p []byte) error {
	if len(p) < 5 || len(p) > MaxPacket {
		return ErrBoundary
	}
	if p[0] == 5 || p[0] == 6 { // READ / WRITE
		if len(p) < 9 {
			return ErrBoundary
		}
		n := binary.BigEndian.Uint32(p[5:9])
		if n > 64 || uint64(n)+21 > uint64(len(p)) {
			return ErrBoundary
		}
		pos := 9 + int(n)
		off := binary.BigEndian.Uint64(p[pos : pos+8])
		if off > uint64(^uint64(0)>>1) {
			return ErrBoundary
		}
		pos += 8
		size := binary.BigEndian.Uint32(p[pos : pos+4])
		pos += 4
		if off+uint64(size) > uint64(^uint64(0)>>1) || size > ChunkSize || (p[0] == 5 && pos != len(p)) || (p[0] == 6 && uint64(pos)+uint64(size) != uint64(len(p))) {
			return ErrBoundary
		}
	}
	switch p[0] {
	case 3, 7, 9, 11, 14, 15, 16, 17, 18, 19, 20:
		if len(p) < 9 {
			return ErrBoundary
		}
		n := binary.BigEndian.Uint32(p[5:9])
		if n > 4096 || uint64(n)+9 > uint64(len(p)) {
			return ErrBoundary
		}
		if validateWirePath(string(p[9:9+int(n)])) != nil {
			return ErrBoundary
		}
	}
	// Validate attribute lengths without constructing wire-sized slices. Extended
	// attributes are unsupported by our handlers and never passed to Attributes.
	switch p[0] {
	case 3, 9, 10, 14:
		if len(p) < 9 {
			return ErrBoundary
		}
		n := binary.BigEndian.Uint32(p[5:9])
		limit := uint32(4096)
		if p[0] == 10 {
			limit = 64
		}
		if n > limit || uint64(n)+13 > uint64(len(p)) {
			return ErrBoundary
		}
		pos := 9 + int(n)
		if p[0] == 3 {
			pos += 4
		}
		if pos+4 > len(p) {
			return ErrBoundary
		}
		flags := binary.BigEndian.Uint32(p[pos : pos+4])
		pos += 4
		if flags & ^uint32(15) == 0 {
			need := 0
			if flags&1 != 0 {
				need += 8
			}
			if flags&2 != 0 {
				need += 8
			}
			if flags&4 != 0 {
				need += 4
			}
			if flags&8 != 0 {
				need += 8
			}
			if pos+need != len(p) {
				return ErrBoundary
			}
		}
	}
	return nil
}

// boundary owns one fixed receive buffer and one outstanding request. This also
// bounds the library's otherwise expanding ordered-response slices. SSH's own
// bounded channel window supplies upstream backpressure. Close wakes all waiters.
type boundary struct {
	io.ReadWriteCloser
	buf       [MaxPacket + 4]byte
	data      []byte
	inspect   func([]byte) error
	response  func([]byte)
	fault     func(error)
	permit    chan struct{}
	done      chan struct{}
	once      sync.Once
	requests  uint32
	remaining int // outbound frame, accessed only by the library's serial writer
}

func newBoundary(c io.ReadWriteCloser) *boundary {
	b := &boundary{ReadWriteCloser: c, permit: make(chan struct{}, 1), done: make(chan struct{})}
	b.permit <- struct{}{}
	return b
}
func (b *boundary) Read(p []byte) (n int, err error) {
	defer func() {
		if err != nil && b.fault != nil {
			b.fault(err)
		}
	}()
	if len(b.data) == 0 {
		if b.requests == ^uint32(0) {
			return 0, ErrBoundary
		}
		b.requests++
		select {
		case <-b.done:
			return 0, io.EOF
		case <-b.permit:
		}
		if _, e := io.ReadFull(b.ReadWriteCloser, b.buf[:4]); e != nil {
			return 0, e
		}
		n := binary.BigEndian.Uint32(b.buf[:4])
		if n > MaxPacket || n < 5 {
			return 0, ErrBoundary
		}
		if _, e := io.ReadFull(b.ReadWriteCloser, b.buf[4:4+int(n)]); e != nil {
			return 0, e
		}
		if e := ValidateRequest(b.buf[4 : 4+int(n)]); e != nil {
			return 0, e
		}
		if b.inspect != nil {
			if e := b.inspect(b.buf[4 : 4+int(n)]); e != nil {
				return 0, e
			}
		}
		b.data = b.buf[:4+int(n)]
	}
	n = copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}
func (b *boundary) Write(p []byte) (int, error) {
	fresh := b.remaining == 0
	if fresh {
		if len(p) < 4 {
			b.Close()
			return 0, ErrBoundary
		}
		n := binary.BigEndian.Uint32(p[:4])
		if n > MaxPacket || n < 5 {
			b.Close()
			return 0, ErrBoundary
		}
		b.remaining = int(n) + 4
	}
	if fresh && b.response != nil {
		b.response(p)
	}
	n, e := b.ReadWriteCloser.Write(p)
	b.remaining -= n
	if e != nil {
		b.Close()
		return n, e
	}
	if n != len(p) {
		b.Close()
		return n, io.ErrShortWrite
	}
	if b.remaining == 0 {
		select {
		case b.permit <- struct{}{}:
		case <-b.done:
		}
	}
	return n, nil
}
func (b *boundary) Close() error {
	var e error
	b.once.Do(func() { close(b.done); e = b.ReadWriteCloser.Close() })
	return e
}
