// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/notify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShownNotifier(t *testing.T) {
	var shown []string
	rec := &notify.RecorderNotifier{}
	s := shownNotifier{n: rec, shown: func(id string) { shown = append(shown, id) }}
	details := &notify.ApprovalDetails{RequesterID: "u_1234567890", TargetIDs: []string{"ttcp_1234567890"}, Duration: time.Hour}
	ev := func(id, kind string, d *notify.ApprovalDetails) notify.Event {
		return notify.Event{Type: "access_request." + kind, RequestID: id, Approval: d}
	}
	ctx := context.Background()
	require.NoError(t, s.Notify(ctx, ev("ar_full", "requested", details)))
	require.NoError(t, s.Notify(ctx, ev("ar_partial", "requested", nil)))
	require.NoError(t, s.Notify(ctx, ev("ar_other", "approved", details)))
	rec.Err = errors.New("down")
	require.Error(t, s.Notify(ctx, ev("ar_failed", "requested", details)))
	assert.Equal(t, []string{"ar_full"}, shown)
}

func TestBuildFanOutApprovers(t *testing.T) {
	resolve := staticResolver("0123456789abcdef0123456789abcdef", nil)
	teams := dest("env://S")
	teams.Type = TypeTeams
	fn := func(string) {}
	_, err := BuildFanOut([]Destination{teams}, Deps{Approvers: map[string]func(string){teams.Name: fn}}, 0, resolve)
	require.NoError(t, err)

	slack := teams
	slack.Type = TypeSlack
	_, err = BuildFanOut([]Destination{slack}, Deps{Approvers: map[string]func(string){slack.Name: fn}}, 0, resolve)
	require.NoError(t, err)
	webhook := teams
	webhook.Type = TypeWebhook
	filtered := teams
	filtered.Kinds = []string{"approved"}
	for name, c := range map[string]struct {
		d         Destination
		approvers map[string]func(string)
	}{
		"unknown name":      {teams, map[string]func(string){"other": fn}},
		"nil function":      {teams, map[string]func(string){teams.Name: nil}},
		"not a chat":        {webhook, map[string]func(string){teams.Name: fn}},
		"no request events": {filtered, map[string]func(string){teams.Name: fn}},
	} {
		_, err := BuildFanOut([]Destination{c.d}, Deps{Approvers: c.approvers}, 0, resolve)
		require.ErrorIs(t, err, ErrInvalidDestination, name)
	}
}
