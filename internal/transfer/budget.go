package transfer

import (
	"errors"
	"sync"
)

var ErrBudget = errors.New("SFTP resource limit")

// Budget is immutable session-wide transfer admission, shared by all connections.
type Budget struct{ slots chan struct{} }

func NewBudget(n int) (*Budget, error) {
	if n < 1 || n > 65536 {
		return nil, ErrBudget
	}
	return &Budget{make(chan struct{}, n)}, nil
}
func (b *Budget) acquire() (func(), error) {
	if b == nil {
		return nil, ErrBudget
	}
	select {
	case b.slots <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-b.slots }) }, nil
	default:
		return nil, ErrBudget
	}
}
func (b *Budget) Active() int { return len(b.slots) }
