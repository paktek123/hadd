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
)

// accessRequestAuditEmitter records access-request events in the audit log. It
// writes only the identifier, grant and timestamp fields of
// accessrequest.Event (the struct has no free-text field by design).
type accessRequestAuditEmitter struct {
	write func(ctx context.Context, op event.Op, operation string) error
}

var _ accessrequest.Emitter = accessRequestAuditEmitter{}

// supportedAuditGrant is the only grant form written to the audit log as is.
var supportedAuditGrant = regexp.MustCompile(`^ids=[A-Za-z0-9_*,]+(;type=[a-z-]+)?;actions=authorize-session$`)

// Emit implements accessrequest.Emitter. A missing writer or a failed write is
// an error, so the operation is refused (an unauditable grant is never given).
func (e accessRequestAuditEmitter) Emit(ctx context.Context, ev accessrequest.Event) error {
	if e.write == nil {
		return herrors.New(ctx, herrors.InvalidParameter, "controller.(accessRequestAuditEmitter).Emit", "access request emitter has no writer")
	}
	grants := make([]string, len(ev.Grants))
	for i, g := range ev.Grants {
		if !supportedAuditGrant.MatchString(g) {
			g = "not-shown"
		}
		grants[i] = g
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
func buildAccessRequestOverlay(ctx context.Context, rw *db.Db, k *kms.Kms, ar *config.AccessRequestsConfig) targets.GrantOverlayProvider {
	const op = "controller.buildAccessRequestOverlay"
	if ar == nil || !ar.Enabled {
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
