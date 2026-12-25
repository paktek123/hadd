// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const arGrant = "ids=ttcp_aaaaaaaaaa;type=target;actions=authorize-session"

type arClock struct{ t time.Time }

func (c arClock) Now() time.Time { return c.t }

type failingRepo struct{ accessrequest.Repository }

func (failingRepo) List(context.Context, accessrequest.ListFilter) ([]accessrequest.Request, error) {
	return nil, errors.New("db down canary-dsn")
}

func approvedRepo(t *testing.T, now time.Time) accessrequest.Repository {
	t.Helper()
	repo := accessrequest.NewMemRepositoryWithClock(func() time.Time { return now })
	_, err := repo.Create(context.Background(), accessrequest.Request{
		Id: "ar_1", RequesterId: "u_req", ScopeId: "p_1", Grants: []string{arGrant},
		State: accessrequest.StateApproved, CreatedAt: now.Add(-2 * time.Hour), DecidedAt: now.Add(-time.Hour),
		DecidedBy: "u_app", ExpiresAt: now.Add(time.Hour), Duration: time.Hour,
		GrantHash: accessrequest.GrantHash([]string{arGrant}),
	})
	require.NoError(t, err)
	return repo
}

func TestNewAccessRequestOverlayGrantsExactlyTheApprovedGrant(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	rec := &accessrequest.RecordingEmitter{}
	p := newAccessRequestOverlay(approvedRepo(t, now), arClock{now}, rec)
	require.NotNil(t, p)
	got, err := p.OverlayGrants(context.Background(), "u_req", "p_1")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, arGrant, got[0].Grant)
	assert.Len(t, rec.Events(), 1)

	other, err := p.OverlayGrants(context.Background(), "u_other", "p_1")
	require.NoError(t, err)
	assert.Empty(t, other, "another user gets nothing")
	otherScope, err := p.OverlayGrants(context.Background(), "u_req", "p_2")
	require.NoError(t, err)
	assert.Empty(t, otherScope, "another scope gets nothing")
}

func TestNewAccessRequestOverlayMissingDependenciesLeaveItUnset(t *testing.T) {
	now := time.Now()
	rec := &accessrequest.RecordingEmitter{}
	assert.Nil(t, newAccessRequestOverlay(nil, arClock{now}, rec))
	assert.Nil(t, newAccessRequestOverlay(approvedRepo(t, now), nil, rec))
	assert.Nil(t, newAccessRequestOverlay(approvedRepo(t, now), arClock{now}, nil))
}

func TestAccessRequestOverlayErrorsGiveNoGrants(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	p := newAccessRequestOverlay(failingRepo{}, arClock{now}, &accessrequest.RecordingEmitter{})
	got, err := p.OverlayGrants(context.Background(), "u_req", "p_1")
	require.ErrorIs(t, err, accessrequest.ErrOverlayUnavailable)
	assert.Empty(t, got)
	assert.NotContains(t, err.Error(), "canary-dsn")
}

func TestAccessRequestAuditEmitter(t *testing.T) {
	ev := accessrequest.Event{Type: accessrequest.EventOverlayAuthorized, RequestId: "ar_1", RequesterId: "u_req", Grants: []string{arGrant, "ids=*;actions=CANARY"}}
	var got string
	e := accessRequestAuditEmitter{write: func(_ context.Context, _ event.Op, operation string) error {
		got = operation
		return nil
	}}
	require.NoError(t, e.Emit(context.Background(), ev))
	assert.Contains(t, got, "access-request.overlay-authorized request_id=ar_1 requester_id=u_req")
	assert.NotContains(t, got, "CANARY")

	// A missing writer or a failed write fails closed: the overlay gives no grant.
	require.Error(t, accessRequestAuditEmitter{}.Emit(context.Background(), ev))
	failing := accessRequestAuditEmitter{write: func(context.Context, event.Op, string) error { return errors.New("sink down") }}
	for name, em := range map[string]accessrequest.Emitter{"no writer": accessRequestAuditEmitter{}, "write fails": failing} {
		p := newAccessRequestOverlay(approvedRepo(t, time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)),
			arClock{time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}, em)
		grants, err := p.OverlayGrants(context.Background(), "u_req", "p_1")
		require.ErrorIs(t, err, accessrequest.ErrOverlayUnavailable, name)
		assert.Empty(t, grants, name)
	}
}

// The record reaches an audit sink, unredacted, as its own event.
func TestAccessRequestAuditReachesAuditSink(t *testing.T) {
	c := event.TestEventerConfig(t, "TestAccessRequestAudit", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	eventer, err := event.NewEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestAccessRequestAudit", c.EventerConfig)
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), eventer)
	require.NoError(t, err)
	ctx, err = event.NewRequestInfoContext(ctx, event.TestRequestInfo(t))
	require.NoError(t, err)

	require.NoError(t, event.WriteAudit(ctx, "api.request", event.WithRequest(&event.Request{Operation: "original-operation"})))
	e := accessRequestAuditEmitter{write: writeFeatureAudit}
	require.NoError(t, e.Emit(ctx, accessrequest.Event{Type: accessrequest.EventOverlayAuthorized, RequestId: "ar_1", Grants: []string{arGrant}}))
	require.NoError(t, event.WriteAudit(ctx, "api.response", event.WithResponse(&event.Response{StatusCode: 200}), event.WithFlush()))

	b, err := os.ReadFile(c.AllEvents.Name())
	require.NoError(t, err)
	assert.Contains(t, string(b), "original-operation")
	assert.Equal(t, 1, strings.Count(string(b), "request_id=ar_1"))
	assert.Contains(t, string(b), "actions=authorize-session")
}

func TestAccessRequestOverlayChangedGrantsGiveNothing(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	repo := accessrequest.NewMemRepositoryWithClock(func() time.Time { return now })
	_, err := repo.Create(context.Background(), accessrequest.Request{
		Id: "ar_1", RequesterId: "u_req", ScopeId: "p_1", Grants: []string{arGrant},
		State: accessrequest.StateApproved, CreatedAt: now.Add(-2 * time.Hour), DecidedAt: now.Add(-time.Hour),
		DecidedBy: "u_app", ExpiresAt: now.Add(time.Hour), Duration: time.Hour,
		GrantHash: accessrequest.GrantHash([]string{"ids=*;type=host;actions=read"}),
	})
	require.NoError(t, err)
	got, err := newAccessRequestOverlay(repo, arClock{now}, &accessrequest.RecordingEmitter{}).OverlayGrants(context.Background(), "u_req", "p_1")
	require.NoError(t, err)
	assert.Empty(t, got)
}
