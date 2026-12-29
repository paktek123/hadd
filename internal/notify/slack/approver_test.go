// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package slack

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/notify"
	"github.com/paktek123/hadd/internal/notify/callback/slackcb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatForApprover(t *testing.T) {
	ev := notify.Event{Type: "access_request.requested", RequestID: "areq_1", ScopeID: "p_1", Timestamp: time.Unix(1, 0)}
	plain, err := Format(ev)
	require.NoError(t, err)
	none, err := FormatForApprover(ev)
	require.NoError(t, err)
	assert.Contains(t, string(none), "cannot be approved from chat")

	ev.Approval = &notify.ApprovalDetails{RequesterID: "u_requester", TargetIDs: []string{"ttcp_a", "tssh_b"}, Duration: time.Hour}
	ignored, err := Format(ev)
	require.NoError(t, err)
	assert.Equal(t, string(plain), string(ignored))
	shown, err := FormatForApprover(ev)
	require.NoError(t, err)
	for _, want := range []string{"requester", "ttcp", "tssh", "1h0m0s"} {
		assert.Contains(t, string(shown), want)
	}
	assert.NotContains(t, string(shown), "cannot be approved")

	ev.Approval = &notify.ApprovalDetails{AllTargets: true, RequesterID: "u_requester", Duration: time.Hour}
	all, err := FormatForApprover(ev)
	require.NoError(t, err)
	assert.Contains(t, string(all), "all targets of the scope")

	ev.Type, ev.Approval = "access_request.approved", nil
	later, err := FormatForApprover(ev)
	require.NoError(t, err)
	assert.NotContains(t, string(later), "cannot be approved")
}

// A press on a button the formatter made must be what the verifier accepts.
func TestFormatForApproverButtons(t *testing.T) {
	ev := notify.Event{Type: "access_request.requested", RequestID: "ar_1234567890", ScopeID: "p_1", Timestamp: time.Unix(1, 0)}
	buttons := func(out []byte) map[string]string {
		var p struct {
			Blocks []struct {
				Type     string `json:"type"`
				Elements []struct {
					ActionID string `json:"action_id"`
					Value    string `json:"value"`
				} `json:"elements"`
			} `json:"blocks"`
		}
		require.NoError(t, json.Unmarshal(out, &p))
		got := map[string]string{}
		for _, b := range p.Blocks {
			if b.Type == "actions" {
				for _, e := range b.Elements {
					got[e.ActionID] = e.Value
				}
			}
		}
		return got
	}

	// Without the details only Deny is offered.
	out, err := FormatForApprover(ev)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{slackcb.ActionDeny: ev.RequestID}, buttons(out))

	ev.Approval = &notify.ApprovalDetails{RequesterID: "u_requester", AllTargets: true, Duration: time.Hour}
	out, err = FormatForApprover(ev)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{slackcb.ActionApprove: ev.RequestID, slackcb.ActionDeny: ev.RequestID}, buttons(out))

	out, err = Format(ev)
	require.NoError(t, err)
	assert.Empty(t, buttons(out))

	ev.Type = "access_request.approved"
	out, err = FormatForApprover(ev)
	require.NoError(t, err)
	assert.Empty(t, buttons(out))
}
