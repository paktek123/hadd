// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"encoding/json"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh/hostkeypolicy"
)

const hostKeyPolicyAuditCaller = event.Op("targets.auditSshHostKeyPolicy")

// auditSshHostKeyPolicy writes an audit event for a change of the host key
// policy of an ssh target. It writes nothing when the fingerprints do not
// change. The event names the actor and the target and holds fingerprints only.
//
// The record goes into the public operation field, which audit redaction keeps.
func auditSshHostKeyPolicy(ctx context.Context, actorId, targetId string, prevKeys, prevCas, newKeys, newCas []string) error {
	const op = "targets.auditSshHostKeyPolicy"
	change, changed, err := hostkeypolicy.NewChange(targetId, prevKeys, prevCas, newKeys, newCas)
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if !changed {
		return nil
	}
	record, err := json.Marshal(struct {
		Actor string `json:"user_id"`
		*hostkeypolicy.Change
	}{actorId, change})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	// The record is its own event: under the request's event id it would
	// replace the request's own record.
	opts := []event.Option{event.WithFlush()}
	if info, ok := event.RequestInfoFromContext(ctx); ok {
		id, err := event.NewId("e")
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		own := *info
		own.EventId = id
		opts = append(opts, event.WithRequestInfo(&own), event.WithId(id))
	}
	opts = append(opts, event.WithRequest(&event.Request{Operation: "ssh_target_host_key_policy_change " + string(record)}))
	if err := event.WriteAudit(ctx, hostKeyPolicyAuditCaller, opts...); err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("unable to write the host key policy audit event"))
	}
	return nil
}

// storedHostKeyPolicy returns the policy of t, or empty lists when t has none
// or it can not be read.
func storedHostKeyPolicy(ctx context.Context, t target.Target) (keys, cas []string) {
	r, ok := t.(hostKeyPolicyReader)
	if !ok {
		return nil, nil
	}
	keys, cas, err := r.HostKeyPolicy(ctx)
	if err != nil {
		return nil, nil
	}
	return keys, cas
}
