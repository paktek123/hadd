// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"testing"
	"time"

	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/api/sessionrecordings"
	"github.com/stretchr/testify/assert"
)

// The end time of a recording has its own row and does not replace the updated
// time.
func TestPrintItemTableEndTime(t *testing.T) {
	out := printItemTable(&sessionrecordings.SessionRecording{
		Id:          "sr_1234567890",
		Scope:       &scopes.ScopeInfo{Id: "global"},
		UpdatedTime: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
		EndTime:     time.Date(2026, 2, 2, 12, 0, 0, 0, time.UTC),
	}, nil)
	assert.Regexp(t, `Updated Time:\s+\S+, \d+ Jan`, out)
	assert.Regexp(t, `End Time:\s+\S+, \d+ Feb`, out)
}
