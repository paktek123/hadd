// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"net"
	"sync"
	"time"
)

// Anyone who knows a session ID can connect and present anything. These bound
// what that costs: the sockets held before an observer is attached, and the
// tokens the controller is asked about.
const (
	maxPending           = 32
	maxPendingPerAddress = 4
	// Failures are counted in a window of this length.
	failureWindow         = time.Minute
	maxFailuresPerAddress = 5
	maxFailures           = 60
)

// limiter admits observers that are not attached yet. Its zero value is ready.
type limiter struct {
	mu      sync.Mutex
	pending map[string]int
	total   int

	windowStart time.Time
	failures    map[string]int
	failed      int
}

// admit lets a connection from addr try to attach. done must be called once it
// is attached or has given up, saying whether it was turned away.
func (l *limiter) admit(addr string) (done func(failed bool), ok bool) {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rotate()
	if l.total >= maxPending || l.pending[addr] >= maxPendingPerAddress ||
		l.failed >= maxFailures || l.failures[addr] >= maxFailuresPerAddress {
		return nil, false
	}
	if l.pending == nil {
		l.pending = map[string]int{}
	}
	l.pending[addr]++
	l.total++

	var once sync.Once
	return func(failed bool) {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			if l.pending[addr]--; l.pending[addr] == 0 {
				delete(l.pending, addr)
			}
			if failed {
				l.rotate()
				l.failures[addr]++
				l.failed++
			}
		})
	}, true
}

// rotate starts a new window when the last one is over. l.mu must be held.
func (l *limiter) rotate() {
	if l.failures == nil || time.Since(l.windowStart) >= failureWindow {
		l.windowStart, l.failures, l.failed = time.Now(), map[string]int{}, 0
	}
}
