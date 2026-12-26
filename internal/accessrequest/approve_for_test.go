// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An approver can shorten the access granted, never lengthen it, and a refused
// limit leaves the request pending with no approval audited.
func TestServiceApproveFor(t *testing.T) {
	ctx := context.Background()
	const grant = "ids=ttcp_1234567890;actions=authorize-session"
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := map[string]struct {
		limit   time.Duration
		want    time.Duration
		wantErr error
	}{
		"omitted":  {limit: 0, want: time.Hour},
		"shorter":  {limit: 10 * time.Minute, want: 10 * time.Minute},
		"equal":    {limit: time.Hour, want: time.Hour},
		"longer":   {limit: time.Hour + time.Second, wantErr: ErrDurationTooLong},
		"negative": {limit: -time.Second, wantErr: ErrInvalidInput},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			repo := NewMemRepository()
			audit := &RecordingEmitter{}
			svc, err := NewService(ServiceConfig{
				Repo: repo, Policy: DefaultApprovalPolicy(), Audit: audit, Clock: fixedClock(now),
				NewId: func() (string, error) { return "ar_1", nil },
			})
			require.NoError(t, err)
			_, err = svc.Create(ctx, Actor{Id: "u_req"}, "p_1", []string{grant}, "why", time.Hour)
			require.NoError(t, err)

			out, err := svc.ApproveFor(ctx, Actor{Id: "u_app", CanApprove: true, Grants: []string{grant}}, "ar_1", tc.limit)
			cur, getErr := repo.Get(ctx, "ar_1")
			require.NoError(t, getErr)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Equal(t, StatePending, cur.State)
				assert.Len(t, audit.Events(), 1) // only the create
				return
			}
			require.NoError(t, err)
			assert.Equal(t, now.Add(tc.want), out.ExpiresAt)
			assert.Equal(t, now.Add(tc.want), cur.ExpiresAt)
			assert.Equal(t, time.Hour, cur.Duration)
			evs := audit.Events()
			assert.Equal(t, now.Add(tc.want), evs[len(evs)-1].NotAfter)
			assert.False(t, cur.Active(now.Add(tc.want)))
		})
	}
}
