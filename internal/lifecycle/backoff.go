package lifecycle

import (
	"math/rand/v2"
	"time"
)

// Backoff is full jitter for transport recovery, with no retry count or age limit.
// It belongs to one recovery loop and must not be shared between goroutines.
type Backoff struct{ ceiling time.Duration }

// Next returns a random wait in [0, min(250ms * 2^attempt, 30s)).
func (b *Backoff) Next() time.Duration {
	if b.ceiling == 0 {
		b.ceiling = 250 * time.Millisecond
	} else if b.ceiling < 30*time.Second {
		b.ceiling *= 2
		if b.ceiling > 30*time.Second {
			b.ceiling = 30 * time.Second
		}
	}
	return time.Duration(rand.Int64N(int64(b.ceiling)))
}

// Reset begins a new transport failure sequence after successful authentication.
func (b *Backoff) Reset() { b.ceiling = 0 }
