// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package notify

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithApprovalDetails(t *testing.T) {
	req := accessrequest.Request{
		Id: "areq_1", RequesterId: "u_requester", ScopeId: "p_1234567890", Justification: "canary-why",
		Grants: []string{"ids=ttcp_aaaaaaaaaa;actions=authorize-session"}, Duration: time.Hour, CreatedAt: time.Unix(1, 0),
	}
	base, err := FromAccessRequest(req, KindRequested)
	require.NoError(t, err)
	assert.Nil(t, base.Approval)

	ev, err := base.WithApprovalDetails(req)
	require.NoError(t, err)
	assert.Equal(t, &ApprovalDetails{RequesterID: "u_requester", TargetIDs: []string{"ttcp_aaaaaaaaaa"}, Duration: time.Hour}, ev.Approval)

	// The default body is unchanged by the details.
	with, err := json.Marshal(ev)
	require.NoError(t, err)
	without, err := json.Marshal(base)
	require.NoError(t, err)
	assert.Equal(t, string(without), string(with))

	var many []string
	for i := range MaxShownTargets + 1 {
		many = append(many, fmt.Sprintf("ttcp_%010d", i))
	}
	for name, change := range map[string]func(*accessrequest.Request){
		"too many targets": func(r *accessrequest.Request) {
			r.Grants = []string{"ids=" + strings.Join(many, ",") + ";actions=authorize-session"}
		},
		"unlisted target": func(r *accessrequest.Request) { r.Grants = []string{"ids=x;actions=authorize-session"} },
		"no requester":    func(r *accessrequest.Request) { r.RequesterId = "" },
		"no duration":     func(r *accessrequest.Request) { r.Duration = 0 },
		"other request":   func(r *accessrequest.Request) { r.Id = "areq_2" },
		"other scope":     func(r *accessrequest.Request) { r.ScopeId = "p_0987654321" },
	} {
		r := req
		change(&r)
		got, err := ev.WithApprovalDetails(r)
		assert.ErrorIs(t, err, ErrInvalidEvent, name)
		assert.Nil(t, got.Approval, name)
	}
	approved := base
	approved.Type = "access_request.approved"
	_, err = approved.WithApprovalDetails(req)
	assert.ErrorIs(t, err, ErrInvalidEvent)
}
