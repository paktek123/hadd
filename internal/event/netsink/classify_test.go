// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"testing"

	"github.com/paktek123/hadd/internal/event/syslogfmt"
	"github.com/stretchr/testify/assert"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]struct {
		sev syslogfmt.Severity
		id  string
	}{
		`{"type":"error"}`:       {syslogfmt.SevError, "error"},
		`{"type":"audit"}`:       {syslogfmt.SevNotice, "audit"},
		`{"type":"system"}`:      {syslogfmt.SevInfo, "system"},
		`{"type":"observation"}`: {syslogfmt.SevInfo, "observation"},
		`{"type":"bad value"}`:   {syslogfmt.SevInfo, "event"},
		`{"type":7}`:             {syslogfmt.SevInfo, "event"},
		`plain text`:             {syslogfmt.SevInfo, "event"},
	} {
		sev, id := classify([]byte(in))
		assert.Equal(t, want.sev, sev, in)
		assert.Equal(t, want.id, id, in)
	}
}
