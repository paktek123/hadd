// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	accessrequestshandler "github.com/paktek123/hadd/internal/daemon/controller/handlers/accessrequests"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/notify/callback/decide"
	"github.com/paktek123/hadd/internal/notify/callback/endpoint"
	"github.com/paktek123/hadd/internal/notify/callback/identity"
	"github.com/paktek123/hadd/internal/notify/callback/slackcb"
	"github.com/paktek123/hadd/internal/notify/callback/teamscb"
	"github.com/paktek123/hadd/internal/notify/sender"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/types/resource"
)

const (
	chatCallbackPath = "/v1/chat-callbacks/"
	// Requests to one callback, counted before they are authenticated.
	chatCallbackPerSecond = 5
	chatCallbackBurst     = 20
	// maxShown bounds the requests remembered as shown, per callback.
	maxShown = 10000
)

// shownRequests remembers which requests were delivered in full to one
// callback's destination. It is per controller and lost on restart: a request
// it does not know cannot be approved from chat, only through the API.
type shownRequests struct {
	mu    sync.Mutex
	ids   map[string]bool
	order []string
}

func (s *shownRequests) add(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ids[id] {
		return
	}
	if s.ids == nil {
		s.ids = map[string]bool{}
	}
	if len(s.order) >= maxShown {
		delete(s.ids, s.order[0])
		s.order = slices.Delete(s.order, 0, 1)
	}
	s.ids[id] = true
	s.order = append(s.order, id)
}

func (s *shownRequests) has(_ context.Context, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ids[id]
}

// auditEnabled reports whether an audit event written with ctx is kept. It
// picks the eventer as event.WriteAudit does.
func auditEnabled(ctx context.Context) bool {
	e, ok := event.EventerFromContext(ctx)
	if !ok {
		e = event.SysEventer()
	}
	return e.AuditEnabled()
}

// chatVerifier authenticates the calls of one provider with its secret: a
// Slack signing secret or a Teams outgoing webhook security token.
func chatVerifier(p identity.Provider, secret []byte) (endpoint.Verify, error) {
	switch p {
	case identity.Slack:
		v, err := slackcb.NewVerifier(secret, nil)
		if err != nil {
			return nil, err
		}
		return endpoint.Slack(v), nil
	case identity.Teams:
		v, err := teamscb.NewVerifier(string(secret), nil)
		if err != nil {
			return nil, err
		}
		return endpoint.Teams(v), nil
	}
	return nil, endpoint.ErrConfig
}

// chatCallbacks builds the handlers of the configured chat_callback blocks.
type chatCallbacks struct {
	configs   []config.ChatCallback
	iamRepoFn common.IamRepoFactory

	shown    map[string]*shownRequests // by callback name
	handlers map[string]http.Handler   // by path, set by build
}

// approvers returns what sender.Deps.Approvers needs, by notifier name.
func (c *chatCallbacks) approvers() map[string]func(string) {
	c.shown = make(map[string]*shownRequests, len(c.configs))
	out := make(map[string]func(string), len(c.configs))
	for _, cfg := range c.configs {
		s := &shownRequests{}
		c.shown[cfg.Name] = s
		out[cfg.Notifier] = s.add
	}
	return out
}

// build creates every handler or none. approvers must have been called. Errors
// carry no secret, secret reference or user.
func (c *chatCallbacks) build(ctx context.Context, rw *db.Db, repo accessrequest.Repository, svc decide.Service, resolve sender.SecretResolver) error {
	const op = "controller.(chatCallbacks).build"
	fail := func() error {
		return errors.New(ctx, errors.InvalidParameter, op, "chat callback could not be built")
	}
	if c.iamRepoFn == nil || rw == nil || repo == nil || svc == nil || resolve == nil {
		return fail()
	}
	// A chat decision must leave a record, and writing one succeeds silently
	// while audit events are off.
	if !auditEnabled(ctx) {
		event.WriteSysEvent(ctx, op, "chat callback refused", "reason", "audit events are not enabled")
		return fail()
	}
	resolver := &accessrequestshandler.UserActorResolver{
		Request:    repo.Get,
		ActiveUser: accessrequestshandler.ActiveUserLookup(rw),
		ParentScope: func(ctx context.Context, scopeId string) (string, error) {
			r, err := c.iamRepoFn()
			if err != nil {
				return "", err
			}
			s, err := r.LookupScope(ctx, scopeId)
			if err != nil {
				return "", err
			}
			if s == nil {
				return "", errors.New(ctx, errors.RecordNotFound, op, "scope not found")
			}
			return s.GetParentId(), nil
		},
		Grants: func(ctx context.Context, userId string, types []resource.Type, scopeId string) (perms.GrantTuples, error) {
			r, err := c.iamRepoFn()
			if err != nil {
				return nil, err
			}
			return r.GrantsForUser(ctx, userId, types, scopeId)
		},
	}
	decider := &decide.Decider{
		Service: svc,
		Actor:   resolver.Actor,
		Allowed: resolver.Allowed,
		Audit: func(ctx context.Context, r decide.Record) error {
			if !auditEnabled(ctx) {
				return errors.New(ctx, errors.InvalidParameter, op, "audit events are not enabled")
			}
			// Ids and fixed words only.
			return writeFeatureAudit(ctx, op, fmt.Sprintf(
				"access-request chat-callback callback=%s provider=%s request=%s user=%s decision=%s outcome=%s reason=%s",
				r.Callback, r.Provider, r.RequestID, r.UserID, r.Decision, r.Outcome, r.Reason))
		},
	}

	handlers := make(map[string]http.Handler, len(c.configs))
	for _, cfg := range c.configs {
		shown := c.shown[cfg.Name]
		if shown == nil {
			return fail()
		}
		secret, err := resolve(cfg.SecretRef)
		if err != nil {
			return fail()
		}
		verify, err := chatVerifier(cfg.Provider, secret)
		if err != nil {
			return fail()
		}
		users, err := identity.New(cfg.Users)
		if err != nil {
			return fail()
		}
		h, err := endpoint.New(endpoint.Config{
			Name: cfg.Name, Provider: cfg.Provider, Verify: verify, Users: users,
			Decider: decider, Shown: shown.has,
			Refused: func(ctx context.Context, reason string) {
				event.WriteSysEvent(ctx, op, "chat callback request refused", "callback", cfg.Name, "reason", reason)
			},
			PerSecond: chatCallbackPerSecond, Burst: chatCallbackBurst,
		}, nil)
		if err != nil {
			return fail()
		}
		handlers[chatCallbackPath+cfg.Name] = h
	}
	c.handlers = handlers
	return nil
}
