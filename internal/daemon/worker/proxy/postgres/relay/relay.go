// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package relay serves one client connection of a PostgreSQL session on the
// worker: it logs in to the server with the injected credential over verified
// TLS, relays the protocol and writes one query audit record per statement.
// It is not registered as a protocol handler, so nothing calls it yet.
//
// It fails closed: the connection ends when the login cannot be made, when a
// message is not understood and when an audit record cannot be written.
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/cancel"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/greeting"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/startup"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/upstreamauth"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/postgres/upstreamtls"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
)

var (
	// ErrRefused means the connection was ended because something is not
	// accepted.
	ErrRefused = errors.New("postgres session refused")
	// ErrAudit means a query audit record could not be written.
	ErrAudit = errors.New("postgres query audit failed")
)

// Config is what one connection needs.
type Config struct {
	SessionId    string
	ConnectionId string
	// User and Password are the injected credential.
	User     string
	Password string
	// CAPEM and ServerName verify the server.
	CAPEM      []byte
	ServerName string
	// AllowMD5 accepts the weak MD5 login method.
	AllowMD5 bool
	// Dial opens a new connection to the server.
	Dial func(context.Context) (net.Conn, error)
	// Audit writes a record. An error ends the connection.
	Audit func(context.Context, queryaudit.Record) error
	// Cancels holds the cancel keys and is shared between connections.
	Cancels *cancel.Registry
	// Mask masks what the server sends. It is nil when the session has no
	// masking rules.
	Mask Masker
	// Check decides whether the text of a statement may be sent to the server,
	// and when not, what to tell the client. It is nil when the session has no
	// guardrail rules.
	Check func(ctx context.Context, statement []byte, prepared bool) (refusal string, blocked bool)
	// Uninspected, when set, records that an execution of a statement that was
	// not inspected is being refused.
	Uninspected func(ctx context.Context)
}

func (c Config) validate() error {
	if c.Dial == nil || c.Audit == nil || c.Cancels == nil {
		return fmt.Errorf("%w: a dialer, an auditor and a cancel registry are required", ErrRefused)
	}
	if _, err := queryaudit.New(c.SessionId, c.ConnectionId, queryaudit.Postgres, queryaudit.CommandQuery, "", ""); err != nil {
		return fmt.Errorf("%w: invalid session or connection id", ErrRefused)
	}
	return nil
}

// Serve handles the client connection until either side ends it or ctx is done.
// It closes client.
func Serve(ctx context.Context, client net.Conn, cfg Config) error {
	if client == nil {
		return fmt.Errorf("%w: no client connection", ErrRefused)
	}
	defer client.Close()
	if err := cfg.validate(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	req, err := startup.Read(client)
	if err != nil {
		return err
	}
	if req.Cancel != nil {
		return cancelRequest(ctx, cfg, *req.Cancel)
	}

	server, session, err := login(ctx, cfg, req.Parameters)
	if err != nil {
		reject(client)
		return err
	}
	defer server.Close()
	stopServer := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stopServer()

	key, remove, err := cfg.Cancels.Register(cfg.SessionId, cancel.ServerKey{ProcessID: session.ProcessID, SecretKey: session.SecretKey})
	if err != nil {
		reject(client)
		return err
	}
	defer remove()
	if err := greeting.Write(client, greeting.Ready{
		Parameters: session.Parameters, ProcessID: key.ProcessID, SecretKey: key.SecretKey, TxStatus: session.TxStatus,
	}); err != nil {
		return err
	}
	return relay(ctx, client, server, cfg)
}

func connect(ctx context.Context, cfg Config) (net.Conn, error) {
	raw, err := cfg.Dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot reach the server", ErrRefused)
	}
	tc, err := upstreamtls.Start(ctx, raw, cfg.CAPEM, cfg.ServerName)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tc, nil
}

func login(ctx context.Context, cfg Config, params map[string]string) (net.Conn, *upstreamauth.Session, error) {
	server, err := connect(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	extra := map[string]string{}
	for k, v := range params {
		if k != "database" {
			extra[k] = v
		}
	}
	session, err := upstreamauth.Login(ctx, server, upstreamauth.Config{
		User: cfg.User, Password: cfg.Password, Database: params["database"], AllowMD5: cfg.AllowMD5, Parameters: extra,
	})
	if err == nil && session.Frontend.ReadBufferLen() != 0 {
		// Bytes already buffered would be lost to the relay.
		err = fmt.Errorf("%w: the server sent data before being asked", ErrRefused)
	}
	if err != nil {
		_ = server.Close()
		return nil, nil, err
	}
	return server, session, nil
}

// cancelRequest passes a cancel on to the server. A key that is not one of this
// session is ignored, as the protocol sends no answer either way.
func cancelRequest(ctx context.Context, cfg Config, k startup.Cancel) error {
	msg, ok := cfg.Cancels.Request(cfg.SessionId, cancel.ClientKey{ProcessID: k.ProcessID, SecretKey: k.SecretKey})
	if !ok {
		return nil
	}
	server, err := connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer server.Close()
	if _, err := server.Write(msg); err != nil {
		return fmt.Errorf("%w: cannot send the cancel request", ErrRefused)
	}
	// The server closes the connection once it has read the request.
	_, _ = io.Copy(io.Discard, server)
	return nil
}

// reject tells the client the session could not be set up, without saying why.
func reject(w io.Writer) {
	b, err := (&pgproto3.ErrorResponse{
		Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: "08006",
		Message: "the session could not be established",
	}).Encode(nil)
	if err == nil {
		_, _ = w.Write(b)
	}
}
