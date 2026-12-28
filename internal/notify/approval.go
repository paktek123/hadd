// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package notify

import (
	"fmt"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
)

// MaxShownTargets is the most target ids a chat message lists. A request for
// more cannot be approved from chat.
const MaxShownTargets = 20

// ApprovalDetails is what an approver must see before approving from chat
// (docs/rfc/notifications.md). It holds ids and a duration only: never the
// justification, names or grant strings.
type ApprovalDetails struct {
	RequesterID string
	TargetIDs   []string
	// AllTargets means all targets of the scope; TargetIDs is then empty.
	AllTargets bool
	Duration   time.Duration
}

// Valid reports whether the details are complete.
func (d *ApprovalDetails) Valid() bool {
	if d == nil || !validText(d.RequesterID, MaxEventIDLen, false) || d.Duration <= 0 {
		return false
	}
	if d.AllTargets {
		return len(d.TargetIDs) == 0
	}
	if len(d.TargetIDs) == 0 || len(d.TargetIDs) > MaxShownTargets {
		return false
	}
	for _, id := range d.TargetIDs {
		if !validText(id, MaxEventIDLen, false) {
			return false
		}
	}
	return true
}

// Targets is the text of the targets line.
func (d *ApprovalDetails) Targets() string {
	if d.AllTargets {
		return "all targets of the scope"
	}
	return strings.Join(d.TargetIDs, ", ")
}

// WithApprovalDetails returns e with the details of req, for a destination that
// has a configured callback. Only formatters made for such a destination show
// them; the default webhook body never contains them. e must be the "requested"
// event of req. When the request cannot be shown in full, the details are left
// out and the error says so.
func (e Event) WithApprovalDetails(req accessrequest.Request) (Event, error) {
	e.Approval = nil
	if e.Type != "access_request."+string(KindRequested) || e.RequestID != req.Id || e.ScopeID != req.ScopeId {
		return e, fmt.Errorf("%w: approval details", ErrInvalidEvent)
	}
	ids, all, ok := accessrequest.RequestedTargets(req)
	d := &ApprovalDetails{RequesterID: req.RequesterId, TargetIDs: ids, AllTargets: all, Duration: req.Duration}
	if !ok || !d.Valid() {
		return e, fmt.Errorf("%w: approval details", ErrInvalidEvent)
	}
	e.Approval = d
	return e, nil
}
