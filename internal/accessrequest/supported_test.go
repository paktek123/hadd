// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewRefusesAccessTheOverlayDoesNotApply(t *testing.T) {
	const ok = "ids=ttcp_1234567890;actions=authorize-session"
	tests := map[string]struct {
		scope  string
		grants []string
	}{
		"org scope":       {"o_1234567890", []string{ok}},
		"global scope":    {"global", []string{ok}},
		"bare prefix":     {"p_", []string{ok}},
		"update":          {"p_1234567890", []string{"ids=ttcp_1234567890;actions=update"}},
		"extra action":    {"p_1234567890", []string{"ids=ttcp_1234567890;actions=authorize-session,read"}},
		"all actions":     {"p_1234567890", []string{"ids=*;type=*;actions=*"}},
		"does not parse":  {"p_1234567890", []string{"not a grant"}},
		"second is wrong": {"p_1234567890", []string{ok, "ids=ttcp_1234567890;actions=read"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := New(fakeClock{t0}, "ar_1", "u_req", tt.scope, tt.grants, "why", time.Hour)
			require.ErrorIs(t, err, ErrUnsupported)
			for _, g := range tt.grants {
				assert.NotContains(t, err.Error(), g)
			}
		})
	}
	_, err := New(fakeClock{t0}, "ar_1", "u_req", "p_1234567890", []string{ok}, "why", time.Hour)
	require.NoError(t, err)
}

// A request stored before the rule existed cannot be approved.
func TestRecordApprovalRefusesLegacyRequest(t *testing.T) {
	req, ap, now := approvalFixture()
	req.Grants = []string{"ids=ttcp_1234567890;actions=read"}
	req.GrantHash = GrantHash(req.Grants)
	ap.Grants = req.Grants
	out, err := RecordApproval(req, ap, now, DefaultApprovalPolicy())
	require.ErrorIs(t, err, ErrUnsupported)
	assert.Equal(t, req, out)
}
