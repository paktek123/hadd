// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"context"
	"slices"

	"github.com/paktek123/hadd/internal/notify"
	"github.com/paktek123/hadd/internal/notify/teams"
)

// approversMatch reports whether every approver entry names a Teams
// destination that receives "requested" events.
func approversMatch(dests []Destination, approvers map[string]func(string)) bool {
	for name, shown := range approvers {
		if shown == nil || !slices.ContainsFunc(dests, func(d Destination) bool {
			return d.Name == name && d.Type == TypeTeams &&
				(len(d.Kinds) == 0 || slices.Contains(d.Kinds, string(notify.KindRequested)))
		}) {
			return false
		}
	}
	return true
}

// shownNotifier reports the requests whose full approval details were
// delivered to a destination.
type shownNotifier struct {
	n     notify.Notifier
	shown func(requestID string)
}

func newApproverNotifier(cfg SenderConfig, deps Deps, shown func(string)) (notify.Notifier, error) {
	n, err := teams.NewApproverSender(notify.WebhookConfig{
		URL:          cfg.URL,
		Secret:       cfg.Secret,
		Resolver:     deps.Resolver,
		AllowedCIDRs: deps.AllowedCIDRs,
	})
	if err != nil {
		return nil, err
	}
	return shownNotifier{n: n, shown: shown}, nil
}

// Notify implements notify.Notifier. A failed delivery shows nothing.
func (s shownNotifier) Notify(ctx context.Context, e notify.Event) error {
	if err := s.n.Notify(ctx, e); err != nil {
		return err
	}
	if e.Type == "access_request."+string(notify.KindRequested) && e.Approval.Valid() {
		s.shown(e.RequestID)
	}
	return nil
}
