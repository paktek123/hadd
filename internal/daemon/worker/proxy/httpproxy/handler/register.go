// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/requestaudit"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionmask"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"google.golang.org/protobuf/types/known/anypb"
)

func init() {
	if err := proxy.RegisterHandler(proxy.HttpHandlerName, handleProxy); err != nil {
		panic(err)
	}
}

// handleProxy adapts the worker proxy Handler contract to Proxy. It refuses the
// session, before the application is dialled, when the session input is
// unusable, when the session carries rule sets other than a masking one it can
// enforce, or when audit events are disabled. Every request is written as an audit event.
func handleProxy(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, _ proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
	const op = "httpproxy.handleProxy"
	if conn == nil {
		return nil, errors.New(controlCtx, errors.InvalidParameter, op, "conn is nil")
	}
	refuse := func(err error) (proxy.ProxyConnFn, error) {
		_ = conn.Close()
		return nil, err
	}
	invalid := func(msg string) (proxy.ProxyConnFn, error) {
		return refuse(errors.New(controlCtx, errors.InvalidParameter, op, msg))
	}
	switch {
	case connId == "":
		return invalid("connection id is empty")
	case pd == nil:
		return invalid("proxy dialer is nil")
	}
	cfg, err := DecodeSessionInput(controlCtx, df, pb)
	if err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("http session input unusable"), errors.WithCode(errors.InvalidParameter)))
	}
	if cfg.ConnectionId != connId {
		return invalid("authorization does not match connection")
	}
	if err := requestaudit.Check(controlCtx); err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithCode(errors.InvalidParameter)))
	}
	if opts := proxy.GetOpts(popts...); len(opts.WithSessionRuleSets.GetRuleSets()) > 0 {
		cfg.Masking, err = sessionmask.FromRuleSets(controlCtx, opts.WithSessionRuleSets, cfg.TargetId, opts.WithSessionPrincipalId)
		if err != nil {
			return refuse(errors.Wrap(controlCtx, err, op, errors.WithCode(errors.InvalidParameter)))
		}
	}
	d := &dialer{pd: pd}
	cfg.Upstream.DialContext = d.dial
	cfg.Audit = requestaudit.Write
	p, err := New(cfg)
	if err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithCode(errors.InvalidParameter)))
	}
	// The handler contract wants the endpoint connected when it returns.
	if d.first, err = pd.Dial(controlCtx); err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("dialing target")))
	}
	return func() {
		defer d.close()
		if err := serveOverPipe(dataCtx, p, conn); err != nil {
			// The error is a fixed one and carries no request content.
			event.WriteError(dataCtx, op, err)
		}
	}, nil
}

// serveOverPipe serves conn through an in memory pipe. The worker's conn runs
// over a websocket, which is closed for good when a deadline passes during a
// read, and the http server sets such deadlines between requests.
func serveOverPipe(ctx context.Context, p *Proxy, conn net.Conn) error {
	near, far := net.Pipe()
	var copies sync.WaitGroup
	copies.Add(2)
	go func() {
		defer copies.Done()
		_, _ = io.Copy(near, conn)
		_ = near.Close()
	}()
	go func() {
		defer copies.Done()
		_, _ = io.Copy(conn, near)
		_ = conn.Close()
		_ = near.Close()
	}()
	err := p.Serve(ctx, far)
	copies.Wait()
	return err
}

// dialer opens the connections of one client connection to the application, all
// of them through the worker's route to the session endpoint.
type dialer struct {
	pd    *proxy.ProxyDialer
	mu    sync.Mutex
	first net.Conn
}

// dial ignores the address: the ProxyDialer reaches the authorized endpoint and
// nothing else.
func (d *dialer) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	// One at a time, since a ProxyDialer is not made for concurrent use.
	d.mu.Lock()
	defer d.mu.Unlock()
	if c := d.first; c != nil {
		d.first = nil
		return c, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.pd.Dial(ctx)
}

// close closes the first connection when no request used it.
func (d *dialer) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.first != nil {
		_ = d.first.Close()
		d.first = nil
	}
}
