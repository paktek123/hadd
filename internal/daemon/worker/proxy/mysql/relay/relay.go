// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package relay serves one client connection of a MySQL session on the worker:
// it logs in to the server with the injected credential over verified TLS,
// passes the allowed commands on one at a time and writes one query audit
// record per query, prepare and execute. It is not registered as a protocol
// handler, so nothing calls it yet.
//
// It fails closed: the connection ends when the login cannot be made, when a
// packet is not understood or a command is not allowed, and when an audit
// record cannot be written.
package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mysql/handshake"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
)

// serverVersion is what the client is told, as the server is only known after
// the client has said which database it wants.
const serverVersion = "8.0.0-hadd"

var (
	// ErrRefused means the connection was ended because something is not
	// accepted.
	ErrRefused = errors.New("mysql session refused")
	// ErrAudit means a query audit record could not be written.
	ErrAudit = errors.New("mysql query audit failed")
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
	// Dial opens a new connection to the server.
	Dial func(context.Context) (net.Conn, error)
	// Audit writes a record. An error ends the connection.
	Audit func(context.Context, queryaudit.Record) error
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

// Serve handles the client connection until either side ends it or ctx is done.
// It closes client.
func Serve(ctx context.Context, client net.Conn, cfg Config) error {
	if client == nil {
		return fmt.Errorf("%w: no client connection", ErrRefused)
	}
	defer client.Close()
	if cfg.Dial == nil || cfg.Audit == nil {
		return fmt.Errorf("%w: a dialer and an auditor are required", ErrRefused)
	}
	if _, err := queryaudit.New(cfg.SessionId, cfg.ConnectionId, queryaudit.MySQL, queryaudit.CommandQuery, "", ""); err != nil {
		return fmt.Errorf("%w: invalid session or connection id", ErrRefused)
	}
	roots := x509.NewCertPool()
	if cfg.ServerName == "" || !roots.AppendCertsFromPEM(cfg.CAPEM) {
		return fmt.Errorf("%w: a CA certificate and a server name are required", ErrRefused)
	}
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	login, err := handshake.ReadClient(client, serverVersion, 1)
	if err != nil {
		return err
	}
	raw, err := cfg.Dial(ctx)
	if err != nil {
		return fmt.Errorf("%w: cannot reach the server", ErrRefused)
	}
	defer raw.Close()
	stopServer := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopServer()
	server, err := handshake.Upstream(ctx, raw, handshake.Config{
		User: cfg.User, Password: cfg.Password, Database: login.Database,
		TLS: &tls.Config{RootCAs: roots, ServerName: cfg.ServerName, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		return err
	}
	if err := login.Accept(client); err != nil {
		return err
	}
	s := &session{cfg: cfg, client: client, server: server.Conn, statements: map[uint32]queryaudit.Record{}}
	err = s.run(ctx)
	if ctx.Err() != nil && !errors.Is(err, ErrAudit) {
		return ctx.Err()
	}
	return err
}
