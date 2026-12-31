// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import (
	"context"
	"net"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/dbinput"
	mongorelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/mongodb/relay"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"google.golang.org/protobuf/types/known/anypb"
)

// MongoDB is the handler of mongodb sessions (docs/rfc/mongodb-targets.md). It
// is not registered: there is no mongodb target type yet.
//
// The relay applies no guardrail or masking rule, so a session that has any
// rule set is refused.
func (h *Handlers) MongoDB() proxy.Handler {
	inner := h.handler(queryaudit.MongoDB, serveMongoDB)
	return func(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, rm proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
		if len(proxy.GetOpts(popts...).WithSessionRuleSets.GetRuleSets()) > 0 {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, errRefused
		}
		return inner(controlCtx, dataCtx, df, conn, pd, connId, pb, rm, popts...)
	}
}

func serveMongoDB(ctx context.Context, client net.Conn, in *dbinput.Input, _ inspection, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
	return mongorelay.Serve(ctx, client, mongorelay.Config{
		SessionId: in.SessionId, ConnectionId: in.ConnectionId,
		User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
		Dial: dial, Audit: audit,
	})
}
