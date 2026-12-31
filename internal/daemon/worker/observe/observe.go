// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package observe copies the output of a live session to observers without
// ever delaying the session itself. The SSH proxy feeds it for recorded
// sessions only. Subscribe does no authorization; Serve asks the controller
// before it subscribes. Handler serves observers over the worker's listener.
package observe

import (
	"errors"
	"sync"
	"time"
)

const (
	// DefaultMaxObservers is the most observers one session has at a time.
	DefaultMaxObservers = 8
	// DefaultQueueLen is how many writes an observer may fall behind.
	DefaultQueueLen = 256
	// maxChunk is the largest slice queued as one item, which with the queue
	// length bounds the memory an observer can hold.
	maxChunk = 32 * 1024
)

var (
	// ErrClosed is returned by Subscribe after Close.
	ErrClosed = errors.New("observe: session is closed")
	// ErrTooManyObservers is returned by Subscribe at the observer limit.
	ErrTooManyObservers = errors.New("observe: too many observers")
)

// maxCells bounds the columns and rows an observer is told of. The watched user
// chooses them, and a watcher draws a screen of that size.
const maxCells = 1000

// Size is the size of the watched terminal.
type Size struct {
	Cols uint32 `json:"cols"`
	Rows uint32 `json:"rows"`
}

// Observer receives the output written after it subscribed.
type Observer struct {
	b      *Broadcaster
	ch     chan []byte
	lagged bool // guarded by b.mu
	// dropped is closed when the observer is dropped for falling behind.
	dropped chan struct{}
	// tracked observers say what they have received. waiting holds when each
	// chunk they have not was queued, oldest first. Guarded by b.mu.
	tracked bool
	waiting []time.Time
	// sizes holds the newest size the observer has not been told of.
	sizes chan Size
}

// Sizes gives the size of the terminal, when it is known and when it changes.
// Only the newest one is kept.
func (o *Observer) Sizes() <-chan Size { return o.sizes }

// tell replaces a size that was not read yet. b.mu must be held.
func (o *Observer) tell(s Size) {
	select {
	case <-o.sizes:
	default:
	}
	o.sizes <- s
}

// SetSize notes the size of the terminal of the session and tells the
// observers. It never blocks. A size without columns or rows is ignored, and a
// large one is cut to maxCells.
func (b *Broadcaster) SetSize(cols, rows uint32) {
	if cols == 0 || rows == 0 {
		return
	}
	s := Size{Cols: min(cols, maxCells), Rows: min(rows, maxCells)}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.size = s
	for o := range b.observers {
		o.tell(s)
	}
}

// received says that the n oldest chunks have reached the observer.
func (o *Observer) received(n int) {
	o.b.mu.Lock()
	defer o.b.mu.Unlock()
	o.waiting = o.waiting[min(n, len(o.waiting)):]
}

// dropIfBehind drops a tracked observer that has been owed output for longer
// than limit.
func (o *Observer) dropIfBehind(limit time.Duration) {
	o.b.mu.Lock()
	defer o.b.mu.Unlock()
	if len(o.waiting) > 0 && time.Since(o.waiting[0]) > limit {
		o.b.drop(o)
	}
}

// drop removes an observer for falling behind. b.mu must be held.
func (b *Broadcaster) drop(o *Observer) {
	if _, ok := b.observers[o]; !ok {
		return
	}
	o.lagged = true
	close(o.dropped)
	b.remove(o)
}

// Dropped is closed as soon as the observer is dropped for falling behind,
// while what was queued before may still be unread.
func (o *Observer) Dropped() <-chan struct{} { return o.dropped }

// C returns the output. It is closed when the session ends, the observer is
// closed or the observer fell too far behind. The received slices are shared
// between observers and must not be modified.
func (o *Observer) C() <-chan []byte { return o.ch }

// Lagged reports whether the observer was dropped for falling behind, so that
// a viewer can be told its picture is incomplete rather than that the session
// ended.
func (o *Observer) Lagged() bool {
	o.b.mu.Lock()
	defer o.b.mu.Unlock()
	return o.lagged
}

// Close removes the observer. It is safe to call more than once.
func (o *Observer) Close() {
	o.b.mu.Lock()
	defer o.b.mu.Unlock()
	o.b.remove(o)
}

// Broadcaster is an io.Writer over the output of one session. The zero value is
// not usable; call New. It is safe for concurrent use.
type Broadcaster struct {
	mu        sync.Mutex
	observers map[*Observer]struct{}
	max       int
	queue     int
	closed    bool
	// joins counts the subscriptions ever made, so that a writer can tell
	// that someone new is watching.
	joins uint64
	// size is zero until the session has a terminal.
	size Size
}

// New returns a Broadcaster with the default limits.
func New() *Broadcaster {
	return &Broadcaster{
		observers: map[*Observer]struct{}{},
		max:       DefaultMaxObservers,
		queue:     DefaultQueueLen,
	}
}

// Subscribe adds an observer.
func (b *Broadcaster) Subscribe() (*Observer, error) {
	return b.subscribe(false)
}

func (b *Broadcaster) subscribe(tracked bool) (*Observer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrClosed
	}
	if len(b.observers) >= b.max {
		return nil, ErrTooManyObservers
	}
	o := &Observer{b: b, ch: make(chan []byte, b.queue), dropped: make(chan struct{}), tracked: tracked, sizes: make(chan Size, 1)}
	if b.size != (Size{}) {
		o.tell(b.size)
	}
	b.observers[o] = struct{}{}
	b.joins++
	return o, nil
}

// remove drops o and closes its channel. b.mu must be held.
func (b *Broadcaster) remove(o *Observer) {
	if _, ok := b.observers[o]; !ok {
		return
	}
	delete(b.observers, o)
	close(o.ch)
}

// Write offers a copy of p to every observer. It never blocks on an observer
// and never fails, so it can sit on the session's data path: an observer whose
// queue is full is dropped instead of getting output with a gap in it.
func (b *Broadcaster) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.write(p)
	return len(p), nil
}

// WriteTold is Write for a writer that tells the watched user about observers.
// told is what it last returned, or zero. When someone has subscribed since,
// nothing is written and ok is false: the writer tells the user and calls again
// with the returned count. So no observer gets output before the user was told.
func (b *Broadcaster) WriteTold(told uint64, p []byte) (joins uint64, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.observers) == 0 {
		return told, true
	}
	if b.joins != told {
		return b.joins, false
	}
	b.write(p)
	return told, true
}

// write offers p to the observers. b.mu must be held.
func (b *Broadcaster) write(p []byte) {
	if len(b.observers) == 0 {
		return
	}
	for rest := p; len(rest) > 0; {
		n := min(len(rest), maxChunk)
		// The caller may reuse p after Write returns.
		chunk := append([]byte(nil), rest[:n]...)
		rest = rest[n:]
		for o := range b.observers {
			select {
			case o.ch <- chunk:
				if o.tracked {
					o.waiting = append(o.waiting, time.Now())
				}
			default:
				b.drop(o)
			}
		}
	}
}

// Close ends the session for all observers. Queued output can still be read.
func (b *Broadcaster) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for o := range b.observers {
		b.remove(o)
	}
	return nil
}
