// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/cmd/config"
	accessrequestshandler "github.com/paktek123/hadd/internal/daemon/controller/handlers/accessrequests"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/notify"
	"github.com/paktek123/hadd/internal/notify/sender"
)

// buildAccessRequestServer builds the access-request API service and the
// sweeper that expires its requests. It returns
// nil, which leaves the API unregistered (fail closed), when the access_requests
// stanza is absent or disabled, its policy is invalid, or any dependency cannot
// be built. Every RPC still requires an explicit access_requests:* grant in the
// adapter. When notifier destinations are configured, the same fan-out that
// startup builds is handed to the Service. If the fan-out cannot be built the
// API is not registered either (fail closed), so an operator never runs with
// a notifier that silently sends nothing. Notification failures never change
// request state. With chat callbacks, their handlers are put in chat.handlers;
// if any cannot be built the API is not registered.
func buildAccessRequestServer(ctx context.Context, rw *db.Db, k *kms.Kms, ar *config.AccessRequestsConfig, notifiers []sender.Destination, chat ...*chatCallbacks) (pbs.AccessRequestServiceServer, *accessrequest.Sweeper) {
	const op = "controller.buildAccessRequestServer"
	if ar == nil || !ar.Enabled {
		return nil, nil
	}
	policy, ok, err := newAccessRequestPolicy(ar.Enabled, ar.MaxTTL)
	if err != nil || !ok {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "invalid policy")
		return nil, nil
	}
	repo, err := accessrequest.NewDBRepository(ctx, rw, rw, k)
	if err != nil {
		// Fixed reason only: the underlying error is never printed.
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "repository could not be built")
		return nil, nil
	}
	var cc *chatCallbacks
	if len(chat) > 0 && chat[0] != nil && len(chat[0].configs) > 0 {
		cc = chat[0]
	}
	var deps sender.Deps
	if cc != nil {
		deps.Approvers = cc.approvers()
	}
	notifier, ok := buildAccessRequestNotifier(ctx, notifiers, deps, sender.DefaultSecretResolver)
	if !ok {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "notifier could not be built")
		return nil, nil
	}
	// The service (which refuses a late decision) and the sweeper (which
	// records the expiry) must use the same pending limit.
	var limits []accessrequest.Option
	if ar.PendingTTL > 0 {
		limits = append(limits, accessrequest.WithMaxPendingAge(ar.PendingTTL))
	}
	core, err := accessrequest.NewService(accessrequest.ServiceConfig{
		Options:  limits,
		Repo:     repo,
		Policy:   policy,
		Audit:    accessRequestAuditEmitter{write: writeFeatureAudit},
		Clock:    accessrequest.SystemClock{},
		NewId:    func() (string, error) { return db.NewPublicId(ctx, "ar") },
		Notifier: notifier,

		DefaultDuration: ar.DefaultTTL,
	})
	if err != nil {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "service could not be built")
		return nil, nil
	}
	srv, err := accessrequestshandler.NewService(core, repo, accessrequestshandler.NewVerifiedActorResolver())
	if err != nil {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "handler could not be built")
		return nil, nil
	}
	// The sweeper shares the notifier so that email send caps stay global.
	sweeper, err := accessrequest.NewSweeper(repo, accessRequestAuditEmitter{write: writeFeatureAudit}, accessrequest.WithSweeperNotifier(notifier), accessrequest.WithSweepOptions(limits...))
	if err != nil {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "expiry sweeper could not be built")
		return nil, nil
	}
	if cc != nil {
		if err := cc.build(ctx, rw, repo, core, sender.DefaultSecretResolver); err != nil {
			event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "chat callback could not be built")
			return nil, nil
		}
	}
	return srv, sweeper
}

// buildAccessRequestNotifier builds the access request notifier from the
// configured destinations. No destinations yields (nil, true): there is
// nothing to notify. Any failure to build the fan-out returns (nil, false) so
// the caller refuses to register the API. The error text is never returned.
func buildAccessRequestNotifier(ctx context.Context, dests []sender.Destination, deps sender.Deps, resolver sender.SecretResolver) (accessrequest.Notifier, bool) {
	if len(dests) == 0 {
		return nil, true
	}
	fanOut, err := buildNotifier(ctx, dests, deps, 0, resolver)
	if err != nil || fanOut == nil {
		return nil, false
	}
	adapter, err := notify.NewAccessRequestNotifier(fanOut)
	if err != nil {
		return nil, false
	}
	if len(deps.Approvers) > 0 {
		adapter.ShowApprovalDetails()
	}
	return adapter, true
}
