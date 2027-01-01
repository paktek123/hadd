// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package database holds the worker handlers of the postgres, mysql, redis and
// mssql target types (docs/rfc/database-targets.md, docs/rfc/redis-targets.md,
// docs/rfc/mssql-targets.md), and registers them.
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
	"regexp"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/dbinput"
	msrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/mssql/relay"
	myrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/mysql/relay"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/cancel"
	pgrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/relay"
	redisrelay "github.com/paktek123/hadd/internal/daemon/worker/proxy/redis/relay"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionguard"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionmask"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/paktek123/hadd/internal/dbaudit/queryevent"
	"github.com/paktek123/hadd/internal/event"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"google.golang.org/protobuf/types/known/anypb"
)

var (
	errRefused     = errors.New("database session refused")
	errSessionOver = errors.New("database session ended after a failed query audit write or too many blocked statements")
	errConnection  = errors.New("database connection ended with an error")
)

// Config is what the operator decides about the handlers.
type Config struct {
	// AllowUnaudited lets sessions run while audit events are disabled. Their
	// statements are then not recorded. It does not cover a failed write.
	AllowUnaudited bool
}

// serveFunc serves one client connection with the relay of a protocol.
type serveFunc func(ctx context.Context, client net.Conn, in *dbinput.Input, inspect inspection, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error

// inspection is what a relay asks about statements. It is empty for a session
// without guardrail rules.
type inspection struct {
	// check decides whether a statement may be sent.
	check func(ctx context.Context, statement []byte, prepared bool) (refusal string, blocked bool)
	// uninspected records the refusal to run a statement that was not checked.
	uninspected func(ctx context.Context)
}

// session is what the connections of one session share.
type session struct {
	ctx     context.Context
	end     context.CancelCauseFunc
	expires time.Time
	// blocks counts the statements the guardrails of the session blocked.
	blocks     *guardrails.BlockCounter
	terminated sync.Once
	// over is set when a review could not be checked. The session ends once
	// the client has been told.
	over atomic.Bool
}

var (
	// placeholderRe matches a postgres parameter placeholder.
	placeholderRe = regexp.MustCompile(`\$[0-9]`)
	// prepareRe matches SQL that prepares a statement, which could then run
	// many times on one approval.
	prepareRe = regexp.MustCompile(`(?i)\bprepare\b`)
)

// approvable reports whether an approval of the text of a statement covers
// what it does: it is not a prepare of the protocol or of SQL, which may run
// many times, and has no parameters, whose values the approver would not see.
func approvable(protocol string, statement []byte, prepared bool) bool {
	// The controller cannot match a statement that is not UTF-8.
	if prepared || !utf8.Valid(statement) || prepareRe.Match(statement) {
		return false
	}
	return protocol != queryaudit.Postgres || !placeholderRe.Match(statement)
}

// Handlers are the handlers of one worker.
type Handlers struct {
	allowUnaudited atomic.Bool
	cancels        cancel.Registry

	mu       sync.Mutex
	sessions map[string]*session

	postgres, mysql, redis, mssql serveFunc
}

// New returns the handlers.
func New(cfg Config) *Handlers {
	h := &Handlers{sessions: map[string]*session{}}
	h.allowUnaudited.Store(cfg.AllowUnaudited)
	h.postgres = func(ctx context.Context, client net.Conn, in *dbinput.Input, inspect inspection, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
		cfg := pgrelay.Config{
			SessionId: in.SessionId, ConnectionId: in.ConnectionId,
			User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
			Dial: dial, Audit: audit, Cancels: &h.cancels,
			Check: inspect.check, Uninspected: inspect.uninspected,
		}
		if in.Mask != nil {
			cfg.Mask = in.Mask
		}
		return pgrelay.Serve(ctx, client, cfg)
	}
	h.mysql = func(ctx context.Context, client net.Conn, in *dbinput.Input, inspect inspection, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
		cfg := myrelay.Config{
			SessionId: in.SessionId, ConnectionId: in.ConnectionId,
			User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
			Dial: dial, Audit: audit,
			Check: inspect.check, Uninspected: inspect.uninspected,
		}
		if in.Mask != nil {
			cfg.Mask = in.Mask
		}
		return myrelay.Serve(ctx, client, cfg)
	}
	h.redis = func(ctx context.Context, client net.Conn, in *dbinput.Input, inspect inspection, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
		// The relay does not mask. A session with masking never gets this far.
		if in.Mask != nil {
			_ = client.Close()
			return errRefused
		}
		cfg := redisrelay.Config{
			SessionId: in.SessionId, ConnectionId: in.ConnectionId,
			User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
			Dial: dial, Audit: audit,
			Uninspected: inspect.uninspected,
		}
		if inspect.check != nil {
			// A redis command can not be approved: it is passed as prepared, so
			// that a require_review rule refuses it.
			cfg.Check = func(ctx context.Context, command []byte) (string, bool) {
				return inspect.check(ctx, command, true)
			}
		}
		return redisrelay.Serve(ctx, client, cfg)
	}
	h.mssql = func(ctx context.Context, client net.Conn, in *dbinput.Input, inspect inspection, dial func(context.Context) (net.Conn, error), audit func(context.Context, queryaudit.Record) error) error {
		// The relay applies no masking. A session with it never gets this far.
		if in.Mask != nil {
			_ = client.Close()
			return errRefused
		}
		cfg := msrelay.Config{
			SessionId: in.SessionId, ConnectionId: in.ConnectionId,
			User: in.User, Password: in.Password, CAPEM: in.CAPEM, ServerName: in.ServerName,
			Dial: dial, Audit: audit,
			Uninspected: inspect.uninspected,
		}
		if inspect.check != nil {
			// A mssql statement can not be approved: it is passed as prepared,
			// so that a require_review rule refuses it.
			cfg.Check = func(ctx context.Context, statement []byte) (string, bool) {
				return inspect.check(ctx, statement, true)
			}
		}
		return msrelay.Serve(ctx, client, cfg)
	}
	return h
}

// Postgres is the handler of postgres sessions.
func (h *Handlers) Postgres() proxy.Handler { return h.handler(queryaudit.Postgres, h.postgres) }

// MySQL is the handler of mysql sessions.
func (h *Handlers) MySQL() proxy.Handler { return h.handler(queryaudit.MySQL, h.mysql) }

// Redis is the handler of redis sessions. It applies guardrail rules and does
// not mask, so it refuses a session that was delivered any other rule set.
func (h *Handlers) Redis() proxy.Handler {
	serve := h.handler(queryaudit.Redis, h.redis)
	return func(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, rm proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
		sets := proxy.GetOpts(popts...).WithSessionRuleSets.GetRuleSets()
		if len(sets) > 1 || (len(sets) == 1 && sets[0].GetKind() != services.SessionRuleSet_KIND_GUARDRAILS) {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, errRefused
		}
		return serve(controlCtx, dataCtx, df, conn, pd, connId, pb, rm, popts...)
	}
}

// MSSQL is the handler of mssql sessions. Its relay applies guardrail rules
// only, so a session with any other rule set is refused.
func (h *Handlers) MSSQL() proxy.Handler {
	serve := h.handler(queryaudit.MSSQL, h.mssql)
	return func(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, rm proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
		sets := proxy.GetOpts(popts...).WithSessionRuleSets.GetRuleSets()
		if len(sets) > 1 || (len(sets) == 1 && sets[0].GetKind() != services.SessionRuleSet_KIND_GUARDRAILS) {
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
		// The limit is a constant in range.
		s.blocks, _ = guardrails.NewBlockCounter(guardrails.DefaultBlocksBeforeTerminate)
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
		opts := proxy.GetOpts(popts...)
		var guard *sessionguard.Guard
		masking := &services.SessionRuleSets{}
		for _, set := range opts.WithSessionRuleSets.GetRuleSets() {
			// Guardrails are enforced by the postgres, mysql, redis and mssql
			// relays. Every other set goes to masking, which refuses what it is not.
			if set.GetKind() != services.SessionRuleSet_KIND_GUARDRAILS || guard != nil ||
				(protocol != queryaudit.Postgres && protocol != queryaudit.MySQL && protocol != queryaudit.Redis && protocol != queryaudit.MSSQL) {
				masking.RuleSets = append(masking.RuleSets, set)
				continue
			}
			// Blocked statements must be on record, whatever the operator
			// allows for other sessions.
			allowUnaudited = false
			if err := queryevent.Check(controlCtx, false); err != nil {
				return refuse(err)
			}
			if guard, err = sessionguard.FromRuleSet(controlCtx, set, in.TargetId, opts.WithSessionPrincipalId); err != nil {
				return refuse(err)
			}
		}
		if len(masking.RuleSets) > 0 {
			m, err := sessionmask.FromRuleSets(controlCtx, masking, in.TargetId, opts.WithSessionPrincipalId)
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
		var inspect inspection
		if guard != nil {
			// refused puts a refused statement on record. It stays refused if
			// this cannot be written, and audit ends the session.
			refused := func(ctx context.Context, ruleId string) {
				if r, err := queryaudit.NewBlocked(in.SessionId, in.ConnectionId, protocol, ruleId); err != nil {
					s.end(errSessionOver)
				} else {
					_ = audit(context.WithoutCancel(ctx), r)
				}
			}
			inspect.check = func(ctx context.Context, statement []byte, prepared bool) (string, bool) {
				// Another connection may have used up the limit.
				if s.over.Load() || s.blocks.Count() >= guardrails.DefaultBlocksBeforeTerminate {
					refused(ctx, "")
					return "the session has too many blocked statements", true
				}
				res := guard.Check(ctx, in.SessionId, statement, approvable(protocol, statement, prepared))
				if res.EndSession {
					s.over.Store(true)
				}
				if !res.Blocked {
					// The check takes time: the session may have ended.
					if s.ctx.Err() != nil || s.over.Load() || s.blocks.Count() >= guardrails.DefaultBlocksBeforeTerminate {
						refused(ctx, "")
						return "the session has ended", true
					}
					return "", false
				}
				if !res.Review {
					s.blocks.Record()
				}
				refused(ctx, res.RuleId)
				return res.Refusal, true
			}
			inspect.uninspected = func(ctx context.Context) {
				s.blocks.Record()
				guard.Uninspected(ctx, in.SessionId)
				refused(ctx, "")
			}
		}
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
			err := serve(ctx, conn, in, inspect, dial, audit)
			if in.Mask != nil {
				_ = in.Mask.Flush()
			}
			if errors.Is(err, pgrelay.ErrAudit) || errors.Is(err, myrelay.ErrAudit) || errors.Is(err, redisrelay.ErrAudit) || errors.Is(err, msrelay.ErrAudit) {
				s.end(errSessionOver)
			}
			// The session ends once the client has been told of the last block.
			if guard != nil && s.blocks.Count() >= guardrails.DefaultBlocksBeforeTerminate {
				s.terminated.Do(func() {
					guard.Terminated(dataCtx, in.SessionId, s.blocks.Count())
					s.end(errSessionOver)
				})
			}
			if s.over.Load() {
				s.end(errSessionOver)
			}
			// A blocked statement has its own event.
			if errors.Is(err, pgrelay.ErrBlocked) || errors.Is(err, myrelay.ErrBlocked) || errors.Is(err, redisrelay.ErrBlocked) || errors.Is(err, msrelay.ErrBlocked) {
				return
			}
			if err != nil && ctx.Err() == nil {
				// The error of a relay is not logged, as it may quote the server.
				event.WriteError(dataCtx, op, errConnection, event.WithInfo("session_id", in.SessionId, "connection_id", in.ConnectionId))
			}
		}, nil
	}
}
