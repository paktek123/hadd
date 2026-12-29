// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"context"
	"time"
)

// Event records one triggered evaluation or refused request. It never carries
// the statement, a hash of it or any model text.
type Event struct {
	SessionId   string
	TargetId    string
	PrincipalId string
	RuleId      string
	RuleSetHash string
	Action      Action
	Level       Level
	Reason      Reason
	Timestamp   time.Time
}

// auditTimeout bounds one audit write.
const auditTimeout = 5 * time.Second

// Auditor writes analyzer events. It must be safe for concurrent use.
type Auditor interface {
	Audit(ctx context.Context, e Event) error
}
