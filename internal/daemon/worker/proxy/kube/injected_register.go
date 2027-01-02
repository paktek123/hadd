// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/errors"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func init() {
	if err := proxy.RegisterHandler(proxy.KubernetesInjectedHandlerName, handleInjectedProxy); err != nil {
		panic(err)
	}
}

// handleInjectedProxy serves one connection of a session with an injected
// credential. It refuses the session, before the API server is dialled, when
// the input or the credential is unusable or the session certificate is
// missing.
func handleInjectedProxy(controlCtx context.Context, dataCtx context.Context, df proxy.DecryptFn, conn net.Conn, pd *proxy.ProxyDialer, connId string, pb *anypb.Any, _ proxy.RecordingManager, popts ...proxy.Option) (proxy.ProxyConnFn, error) {
	const op = "kube.handleInjectedProxy"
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
	case df == nil:
		return invalid("the credential cannot be decrypted")
	case pb == nil:
		return invalid("missing kubernetes session input")
	}
	in := &services.KubernetesInjectedSessionInput{}
	if err := pb.UnmarshalTo(in); err != nil {
		return invalid("session input is not a KubernetesInjectedSessionInput")
	}
	base, err := anypb.New(in.GetSession())
	if err != nil || in.GetSession() == nil {
		return invalid("session input has no api server settings")
	}
	cfg, err := decodeKubernetesSessionInput(controlCtx, nil, base)
	if err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithCode(errors.InvalidParameter)))
	}
	if cfg.ConnectionId != connId {
		return invalid("authorization does not match connection")
	}
	if in.GetExpiration() == nil || len(in.GetInjectedCredential()) == 0 {
		return invalid("session input has no expiration or injected credential")
	}
	// An injected session does not run unaudited.
	if err := checkAudit(controlCtx); err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithCode(errors.InvalidParameter)))
	}
	// The decryption errors are not wrapped: they could carry secret values.
	credential := &services.KubernetesInjectedCredential{}
	if err := df(controlCtx, in.GetInjectedCredential(), credential); err != nil {
		return invalid("the injected credential could not be decrypted")
	}
	defer proto.Reset(credential)
	opts := proxy.GetOpts(popts...)
	d := &dialer{pd: pd}
	inj, err := newInjector(injectedConfig{
		Config:            cfg.Config,
		Certificate:       opts.WithSessionCertificate,
		PrivateKey:        opts.WithSessionPrivateKey,
		Token:             credential.GetToken(),
		ClientCertificate: []byte(credential.GetClientCertificate()),
		ClientKey:         []byte(credential.GetClientKey()),
		Expiration:        in.GetExpiration().AsTime(),
		Dial:              d.dial,

		SessionId:    in.GetSession().GetSessionId(),
		ConnectionId: connId,
		Audit:        writeAudit,
	})
	if err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithCode(errors.InvalidParameter)))
	}
	// The handler contract wants the endpoint connected when it returns.
	if d.first, err = pd.Dial(controlCtx); err != nil {
		return refuse(errors.Wrap(controlCtx, err, op, errors.WithMsg("dialing api server")))
	}
	return func() {
		defer d.close()
		serveOverPipe(dataCtx, inj, conn)
	}, nil
}

// serveOverPipe serves conn through an in memory pipe. The worker's conn runs
// over a websocket, which is closed for good when a deadline passes during a
// read, and the http server sets such deadlines between requests.
func serveOverPipe(ctx context.Context, inj *injector, conn net.Conn) {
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
	inj.serve(ctx, far)
	copies.Wait()
}

// dialer opens the connections of one client connection to the API server, all
// of them through the worker's route to the session endpoint.
type dialer struct {
	pd    *proxy.ProxyDialer
	mu    sync.Mutex
	first net.Conn
}

func (d *dialer) dial(ctx context.Context) (net.Conn, error) {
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
