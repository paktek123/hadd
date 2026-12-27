// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func approvedJSON(expires string) string {
	return `{"id":"ar_1234567890","scope_id":"p_1234567890","state":"approved","version":2,"duration_seconds":28800,` +
		`"decided_time":"2026-01-02T03:00:00Z","expiration_time":"` + expires + `"}`
}

func TestApproveSendsShorterDuration(t *testing.T) {
	srv, seen := fakeController(t, http.StatusOK, approvedJSON("2026-01-02T04:00:00Z"))
	code, ui := runCmd(t, "approve", srv.URL, "-id", "ar_1234567890", "-version", "1", "-duration-seconds", "1h")
	require.Equal(t, 0, code, ui.ErrorWriter.String())
	reqs := seen()
	require.Len(t, reqs, 1)
	assert.EqualValues(t, 3600, reqs[0].body["duration_seconds"])
}

// A controller that ignores the field approves for the full request: the
// command must say so instead of reporting success.
func TestApproveReportsIgnoredDuration(t *testing.T) {
	srv, _ := fakeController(t, http.StatusOK, approvedJSON("2026-01-02T11:00:00Z"))
	code, ui := runCmd(t, "approve", srv.URL, "-id", "ar_1234567890", "-version", "1", "-duration-seconds", "1h")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, ui.ErrorWriter.String(), "did not apply -duration-seconds")
}
