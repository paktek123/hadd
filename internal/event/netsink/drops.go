// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"log"
	"sync"
	"time"
)

// dropReportInterval is the least time between two warnings about lost events.
const dropReportInterval = time.Minute

// dropReporter warns while a sink is losing events. It runs from Write, so it
// needs no goroutine, and logs only a count: never the destination or an
// entry. It does not write to the eventer, which would feed the sink itself.
type dropReporter struct {
	mu       sync.Mutex
	next     time.Time
	reported uint64

	now  func() time.Time     // nil uses time.Now
	logf func(string, ...any) // nil uses log.Printf
}

func (r *dropReporter) check(dropped func() uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now
	if r.now != nil {
		now = r.now
	}
	t := now()
	if t.Before(r.next) {
		return
	}
	total := dropped()
	if total <= r.reported {
		return
	}
	logf := log.Printf
	if r.logf != nil {
		logf = r.logf
	}
	logf("[WARN] event sink: %d events dropped since the last report (%d in total)", total-r.reported, total)
	r.reported = total
	r.next = t.Add(dropReportInterval)
}
