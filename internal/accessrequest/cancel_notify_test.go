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

// noDecisionTime reads like the database repository, which keeps no decision
// time for a cancelled request.
type noDecisionTime struct{ Repository }

func (r noDecisionTime) Update(ctx context.Context, req Request) (Request, error) {
	out, err := r.Repository.Update(ctx, req)
	if out.State == StateCancelled {
		out.DecidedAt = time.Time{}
	}
	return out, err
}

func TestService_CancelNoticeHasADecisionTime(t *testing.T) {
	f := newSvc(t)
	r := f.create(t)
	f.svc.cfg.Repo = noDecisionTime{f.repo}
	_, err := f.svc.Cancel(context.Background(), reqr, r.Id)
	require.NoError(t, err)
	last := len(f.note.got) - 1
	require.GreaterOrEqual(t, last, 0)
	assert.Equal(t, NotifyCancelled, f.note.kinds[last])
	assert.Equal(t, f.clock.Now(), f.note.got[last].DecidedAt)
}
