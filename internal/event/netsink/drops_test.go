// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestDropReporter(t *testing.T) {
	now := time.Unix(1000, 0)
	var lines []string
	r := &dropReporter{
		now:  func() time.Time { return now },
		logf: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) },
	}
	var dropped uint64
	get := func() uint64 { return dropped }

	r.check(get)
	assert.Empty(t, lines, "nothing lost, nothing logged")
	dropped = 3
	r.check(get)
	dropped = 10
	r.check(get)
	assert.Len(t, lines, 1, "at most one line per interval")
	now = now.Add(dropReportInterval)
	r.check(get)
	assert.Equal(t, []string{
		"[WARN] event sink: 3 events dropped since the last report (3 in total)",
		"[WARN] event sink: 7 events dropped since the last report (10 in total)",
	}, lines)
}
