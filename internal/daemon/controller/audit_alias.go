// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"

	"github.com/paktek123/hadd/internal/alias"
	"github.com/paktek123/hadd/internal/event"
	"google.golang.org/protobuf/proto"
)

// auditRequest is the request part of an audit event. The details hold the
// resolved ids; when the caller named a resource by an alias, the alias is
// recorded next to them.
func auditRequest(ctx context.Context, details proto.Message) *event.Request {
	r := &event.Request{Details: details}
	if a := alias.FromContext(ctx); a != nil {
		r.AliasId = a.PublicId
		r.AliasValue = a.Value
	}
	return r
}
