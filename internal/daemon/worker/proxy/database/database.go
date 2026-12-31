// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package database holds the worker handlers of the postgres, mysql and redis
// target types (docs/rfc/database-targets.md, docs/rfc/redis-targets.md), and
// registers them.
//
// A session is refused when its input is missing or invalid, and when audit
// events are disabled unless the operator allows unaudited sessions. A query
// audit record that cannot be written ends the session: its open connections
// are closed and new ones are refused.
package database

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/dbinput"
	myrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/mysql/relay"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/cancel"
	pgrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/relay"
	redisrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/redis/relay"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionmask"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/paktek123/hadd/internal/dbaudit/queryevent"
	"github.com/paktek123/hadd/internal/event"
	"google.golang.org/protobuf/types/known/anypb"
)

var (
	errRefused     = errors.New("database session refused")
	errSessionOver = errors.New("database session ended after a failed query audit write")
	errConnection  = errors.New("database connection ended with an error")
)

// Config is what the operator decides about the handlers.
type Config struct {
	// AllowUnaudited lets sessions run while audit events are disabled. Their
	// statements are then not recorded. It does not cover a failed write.
	AllowUnaudited bool
}

// serveFunc serves one client connection with the relay of a protocol.
type serveFunc func(ctx context.Context, client net.Conn, in *dbinput.Input, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error

// session is what the connections of one session share.
type session struct {
	ctx     context.Context
	end     context.CancelCauseFunc
	expires time.Time
}

// Handlers are the handlers of one worker.
type Handlers struct {
	allowUnaudited atomic.Bool
	cancels        cancel.Registry

	mu       sync.Mutex
	sessions map[string]*session

	postgres, mysql, redis serveFunc
}

// New returns the handlers.
func New(cfg Config) *Handlers {
	h := &Handlers{sessions: map[string]*session{}}
	h.allowUnaudited.Store(cfg.AllowUnaudited)
	h.postgres = func(ctx context.Context, client net.Conn, in *dbinput.Input, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
		cfg := pgrelay.Config{
			SessionId: in.SessionId, ConnectionId: in.ConnectionId,
			User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
			Dial: dial, Audit: audit, Cancels: &h.cancels,
		}
		if in.Mask != nil {
			cfg.Mask = in.Mask
		}
		return pgrelay.Serve(ctx, client, cfg)
	}
	h.mysql = func(ctx context.Context, client net.Conn, in *dbinput.Input, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
		cfg := myrelay.Config{
			SessionId: in.SessionId, ConnectionId: in.ConnectionId,
			User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
			Dial: dial, Audit: audit,
		}
		if in.Mask != nil {
			cfg.Mask = in.Mask
		}
		return myrelay.Serve(ctx, client, cfg)
	}
	h.redis = func(ctx context.Context, client net.Conn, in *dbinput.Input, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
		// The relay cannot mask. A session with rules never gets this far.
		if in.Mask != nil {
			_ = client.Close()
			return errRefused
		}
		return redisrelay.Serve(ctx, client, redisrelay.Config{
			SessionId: in.SessionId, ConnectionId: in.ConnectionId,
			User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
			Dial: dial, Audit: audit,
		})
	}
	return h
}

// Postgres is the handler of postgres sessions.
func (h *Handlers) Postgres() proxy.Handler { return h.handler(queryaudit.Postgres, h.postgres) }

// MySQL is the handler of mysql sessions.
func (h *Handlers) MySQL() proxy.Handler { return h.handler(queryaudit.MySQL, h.mysql) }

// Redis is the handler of redis sessions. It applies no rule sets, so it
// refuses a session that was delivered any.
func (h *Handlers) Redis() proxy.Handler {
	serve := h.handler(queryaudit.Redis, h.redis)
	return func(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, rm proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
		if len(proxy.GetOpts(popts...).WithSessionRuleSets.GetRuleSets()) > 0 {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, errRefused
		}
		return serve(controlCtx, dataCtx, df, conn, pd, connId, pb, rm, popts...)
	}
}

// session returns the shared state of id, dropping that of expired sessions.
func (h *Handlers) session(id string, expires time.Time) *session {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for k, s := range h.sessions {
		if now.After(s.expires) {
			s.end(context.Canceled)
			delete(h.sessions, k)
		}
	}
	s := h.sessions[id]
	if s == nil {
		s = &session{}
		s.ctx, s.end = context.WithCancelCause(context.Background())
		h.sessions[id] = s
	}
	if expires.After(s.expires) {
		s.expires = expires
	}
	return s
}

func (h *Handlers) handler(protocol string, serve serveFunc) proxy.Handler {
	return func(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, _ proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
		const op = "database.handler"
		if conn == nil {
			return nil, errRefused
		}
		refuse := func(err error) (proxy.ProxyConnFn, error) {
			_ = conn.Close()
			return nil, err
		}
		if pd == nil || connId == "" {
			return refuse(errRefused)
		}
		in, err := dbinput.Decode(controlCtx, df, pb, protocol, connId)
		if err != nil {
			return refuse(err)
		}
		allowUnaudited := h.allowUnaudited.Load()
		if err := queryevent.Check(controlCtx, allowUnaudited); err != nil {
			return refuse(err)
		}
		if opts := proxy.GetOpts(popts...); len(opts.WithSessionRuleSets.GetRuleSets()) > 0 {
			m, err := sessionmask.FromRuleSets(controlCtx, opts.WithSessionRuleSets, in.TargetId, opts.WithSessionPrincipalId)
			if err != nil {
				return refuse(err)
			}
			if in.Mask, err = m.NewMasker(dataCtx, in.SessionId); err != nil {
				return refuse(err)
			}
		}
		s := h.session(in.SessionId, in.Expiration)
		if s.ctx.Err() != nil {
			return refuse(errSessionOver)
		}
		// The worker expects the server to have been reached when the handler
		// returns.
		first, err := pd.Dial(controlCtx)
		if err != nil {
			return refuse(errors.New("cannot reach the database server"))
		}
		var used atomic.Bool
		dial := func(ctx context.Context) (net.Conn, error) {
			if used.CompareAndSwap(false, true) {
				return first, nil
			}
			return pd.Dial(ctx)
		}
		write := queryevent.Auditor(allowUnaudited)
		audit := func(ctx context.Context, r queryaudit.Record) error {
			if err := write(ctx, r); err != nil {
				s.end(errSessionOver)
				return err
			}
			return nil
		}
		closeUnused := func() {
			if used.CompareAndSwap(false, true) {
				_ = first.Close()
			}
		}
		// In case the returned function is never called.
		unused := context.AfterFunc(dataCtx, closeUnused)
		return func() {
			defer unused()
			ctx, stop := context.WithDeadline(dataCtx, in.Expiration)
			defer stop()
			unhook := context.AfterFunc(s.ctx, stop)
			defer unhook()
			defer closeUnused()
			// The session may have ended since the handler was called.
			if s.ctx.Err() != nil {
				_ = conn.Close()
				return
			}
			err := serve(ctx, conn, in, dial, audit)
			if in.Mask != nil {
				_ = in.Mask.Flush()
			}
			if errors.Is(err, pgrelay.ErrAudit) || errors.Is(err, myrelay.ErrAudit) || errors.Is(err, redisrelay.ErrAudit) {
				s.end(errSessionOver)
			}
			if err != nil && ctx.Err() == nil {
				// The error of a relay is not logged, as it may quote the server.
				event.WriteError(dataCtx, op, errConnection, event.WithInfo("session_id", in.SessionId, "connection_id", in.ConnectionId))
			}
		}, nil
	}
}
