// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOverlayWindowCapsSessionExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	const session = int64(1000 + 8*3600)
	ctx, w := withOverlayWindow(context.Background())
	assert.Equal(t, session, w.capSeconds("ttcp_1", session), "no overlay grant")

	recordOverlayEnd(ctx, "ids=ttcp_2;actions=authorize-session", now.Add(time.Minute))
	assert.Equal(t, session, w.capSeconds("ttcp_1", session), "another target")

	recordOverlayEnd(ctx, "ids=ttcp_1;actions=authorize-session", now.Add(5*time.Minute))
	recordOverlayEnd(ctx, "ids=ttcp_1;actions=authorize-session", now.Add(time.Minute))
	assert.Equal(t, int64(1300), w.capSeconds("ttcp_1", session), "latest request wins")
	assert.Equal(t, int64(1100), w.capSeconds("ttcp_1", 1100), "never extends")

	ctx, w = withOverlayWindow(context.Background())
	recordOverlayEnd(ctx, "ids=*;type=target;actions=authorize-session", now.Add(time.Minute))
	assert.Equal(t, int64(1060), w.capSeconds("ttcp_1", session), "grant on all targets")

	recordOverlayEnd(context.Background(), "ids=ttcp_1", now) // no window: no panic
}

// The overlay must record each request's end on the window carried by the
// context it is given; without that the cap silently stops applying.
func TestOverlayGrantsRecordsSessionWindow(t *testing.T) {
	ctx, w := withOverlayWindow(context.Background())
	o := AccessRequestOverlay{
		Source: ovSource{reqs: []accessrequest.Request{ovReq(accessrequest.StateApproved, nil)}},
		Clock:  ovClock{ovNow},
		Audit:  &ovAudit{},
	}
	_, err := o.OverlayGrants(ctx, "u_req", "p_1")
	require.NoError(t, err)

	end := ovNow.Add(time.Hour).Unix()
	assert.Equal(t, end, w.capSeconds("ttcp_aaaaaaaaaa", end+3600))
	assert.Equal(t, end+3600, w.capSeconds("ttcp_aaaaaaaaa", end+3600), "an id prefix is another target")
}
