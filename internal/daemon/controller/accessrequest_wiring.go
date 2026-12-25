// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	"github.com/paktek123/hadd/internal/db"
	herrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/notify/sender"
)

// accessRequestAuditEmitter records access-request events in the audit log. It
// writes only the identifier, grant and timestamp fields of
// accessrequest.Event (the struct has no free-text field by design).
type accessRequestAuditEmitter struct {
	write func(ctx context.Context, op event.Op, operation string) error
}

var _ accessrequest.Emitter = accessRequestAuditEmitter{}

// The values of a supported grant that may be written to the audit log.
var (
	auditGrantIds  = regexp.MustCompile(`^[A-Za-z0-9_*,]+$`)
	auditGrantType = regexp.MustCompile(`^[a-z-]+$`)
)

// auditGrant returns the form of g written to the audit log: the canonical
// `ids=...;type=...;actions=authorize-session`, whatever order g's segments are
// in. Any other grant returns "not-shown".
func auditGrant(g string) string {
	const notShown = "not-shown"
	var ids, typ, actions string
	for _, seg := range strings.Split(g, ";") {
		key, value, ok := strings.Cut(seg, "=")
		var field *string
		switch key {
		case "ids", "id":
			field = &ids
		case "type":
			field = &typ
		case "actions":
			field = &actions
		}
		if !ok || field == nil || value == "" || *field != "" {
			return notShown
		}
		*field = value
	}
	if actions != "authorize-session" || !auditGrantIds.MatchString(ids) {
		return notShown
	}
	out := "ids=" + ids
	if typ != "" {
		if !auditGrantType.MatchString(typ) {
			return notShown
		}
		out += ";type=" + typ
	}
	return out + ";actions=" + actions
}

// Emit implements accessrequest.Emitter. A missing writer or a failed write is
// an error, so the operation is refused (an unauditable grant is never given).
func (e accessRequestAuditEmitter) Emit(ctx context.Context, ev accessrequest.Event) error {
	if e.write == nil {
		return herrors.New(ctx, herrors.InvalidParameter, "controller.(accessRequestAuditEmitter).Emit", "access request emitter has no writer")
	}
	grants := make([]string, len(ev.Grants))
	for i, g := range ev.Grants {
		grants[i] = auditGrant(g)
	}
	return e.write(ctx, "controller.accessRequestAudit", fmt.Sprintf(
		"%s request_id=%s requester_id=%s approver_id=%s grants=[%s] at=%s not_after=%s",
		ev.Type, ev.RequestId, ev.RequesterId, ev.ApproverId, strings.Join(grants, " "),
		ev.At.UTC().Format(time.RFC3339), ev.NotAfter.UTC().Format(time.RFC3339),
	))
}

// newAccessRequestOverlay builds the grant overlay provider over repo. It
// returns nil when repo is nil, which leaves the target service without an
// overlay (base grants only). It enables no request creation: that is the
// access request API.
func newAccessRequestOverlay(repo accessrequest.Repository, clock accessrequest.Clock, audit accessrequest.Emitter) targets.GrantOverlayProvider {
	if repo == nil || clock == nil || audit == nil {
		return nil
	}
	return targets.AccessRequestOverlay{
		Source: accessrequest.RepositorySource{Repo: repo},
		Clock:  clock,
		Audit:  audit,
	}
}

// buildAccessRequestOverlay builds the DB-backed provider, only when the
// access_requests stanza is enabled: turning the feature off also stops
// approved requests from granting anything. A repository that
// cannot be built is reported as a system event and leaves the overlay unset
// (no extra grants), never an error that blocks startup.
func buildAccessRequestOverlay(ctx context.Context, rw *db.Db, k *kms.Kms, ar *config.AccessRequestsConfig, notifiers []sender.Destination) targets.GrantOverlayProvider {
	const op = "controller.buildAccessRequestOverlay"
	if ar == nil || !ar.Enabled {
		return nil
	}
	// A notifier that cannot be built leaves the API unregistered, so nobody
	// could list or revoke requests. Approved requests then grant nothing.
	if _, ok := buildAccessRequestNotifier(ctx, notifiers, sender.Deps{}, sender.DefaultSecretResolver); !ok {
		event.WriteSysEvent(ctx, op, "access request overlay not configured", "reason", "notifier could not be built")
		return nil
	}
	repo, err := accessrequest.NewDBRepository(ctx, rw, rw, k)
	if err != nil {
		// Log a fixed reason only: the underlying error is never printed so a
		// DSN or other detail cannot leak into the event stream.
		reason := "repository could not be built"
		if errors.Is(err, accessrequest.ErrInvalidInput) {
			reason = "invalid repository dependencies"
		}
		event.WriteSysEvent(ctx, op, "access request overlay not configured", "reason", reason)
		return nil
	}
	return newAccessRequestOverlay(repo, accessrequest.SystemClock{}, accessRequestAuditEmitter{write: writeFeatureAudit})
}
