// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package relay serves one client connection of a Redis session on the worker
// (docs/rfc/redis-targets.md): it signs in to the server with the injected
// credential over verified TLS, passes the allowed commands on one at a time and
// writes a query audit record for each. It is not registered as a protocol
// handler, so nothing calls it yet.
//
// It fails closed: the connection ends when the sign-in cannot be made, when
// data is not understood and when an audit record cannot be written.
package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/paktek123/hadd/internal/dbaudit/rediscommand"
)

var (
	// ErrRefused means the connection was ended because something is not
	// accepted.
	ErrRefused = errors.New("redis session refused")
	// ErrAudit means a query audit record could not be written.
	ErrAudit = errors.New("redis query audit failed")
)

const (
	// loginTimeout bounds the TLS handshake and the sign-in.
	loginTimeout = 30 * time.Second
	// goneGrace is how long replies are still awaited after the client stopped
	// sending, so that a blocking command of a client that left does not hold
	// the server connection.
	goneGrace = 5 * time.Second

	refusedReply = "-ERR hadd does not allow this command\r\n"
	loginReply   = "-ERR hadd could not sign in to the server\r\n"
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
}

// Serve handles the client connection until either side ends it or ctx is done.
// It closes client.
func Serve(ctx context.Context, client net.Conn, cfg Config) error {
	if client == nil {
		return fmt.Errorf("%w: no client connection", ErrRefused)
	}
	defer client.Close()
	if cfg.Dial == nil || cfg.Audit == nil || cfg.User == "" || cfg.Password == "" {
		return fmt.Errorf("%w: a dialer, an auditor and a credential are required", ErrRefused)
	}
	if _, err := queryaudit.NewRedisCommand(cfg.SessionId, cfg.ConnectionId, rediscommand.Other, 0, ""); err != nil {
		return fmt.Errorf("%w: invalid session or connection id", ErrRefused)
	}
	roots := x509.NewCertPool()
	if cfg.ServerName == "" || !roots.AppendCertsFromPEM(cfg.CAPEM) {
		return fmt.Errorf("%w: a CA certificate and a server name are required", ErrRefused)
	}
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	raw, err := cfg.Dial(ctx)
	if err != nil {
		return fmt.Errorf("%w: cannot reach the server", ErrRefused)
	}
	defer raw.Close()
	stopServer := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopServer()
	server := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: cfg.ServerName, MinVersion: tls.VersionTLS12})
	replies := bufio.NewReaderSize(server, maxLine)
	if err := login(ctx, server, replies, cfg); err != nil {
		_, _ = io.WriteString(client, loginReply)
		return err
	}
	err = relay(ctx, client, server, replies, cfg)
	if ctx.Err() != nil && !errors.Is(err, ErrAudit) {
		return ctx.Err()
	}
	return err
}

// login signs in. Its errors never quote what the server said.
func login(ctx context.Context, server *tls.Conn, replies *bufio.Reader, cfg Config) error {
	if err := server.SetDeadline(time.Now().Add(loginTimeout)); err != nil {
		return fmt.Errorf("%w: cannot reach the server", ErrRefused)
	}
	if err := server.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("%w: the server's TLS could not be verified", ErrRefused)
	}
	if _, err := server.Write(encode([]byte("AUTH"), []byte(cfg.User), []byte(cfg.Password))); err != nil {
		return fmt.Errorf("%w: the sign-in could not be sent", ErrRefused)
	}
	line, err := readLine(replies)
	if err != nil || string(line) != "+OK" {
		return fmt.Errorf("%w: the server did not accept the sign-in", ErrRefused)
	}
	if err := server.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("%w: cannot reach the server", ErrRefused)
	}
	return nil
}

type command struct {
	args [][]byte
	err  error
}

// relay passes commands on one at a time and returns when the client leaves.
func relay(ctx context.Context, client net.Conn, server net.Conn, replies *bufio.Reader, cfg Config) error {
	commands := make(chan command)
	done := make(chan struct{})
	defer close(done)
	// Read apart, so that a client that leaves is noticed while a reply is
	// awaited.
	go func() {
		r := bufio.NewReaderSize(client, maxLine)
		for {
			args, err := readCommand(r)
			if err != nil {
				_ = server.SetReadDeadline(time.Now().Add(goneGrace))
			}
			select {
			case commands <- command{args, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	out := bufio.NewWriter(client)
	inMulti := false
	for {
		c := <-commands
		switch {
		case c.err == io.EOF:
			return nil
		case c.err != nil:
			return c.err
		}
		name, allowed := rediscommand.Check(c.args)
		data := encode(c.args...)
		record, err := queryaudit.NewRedisCommand(cfg.SessionId, cfg.ConnectionId, name, len(data), "")
		if err != nil {
			return fmt.Errorf("%w: cannot build the record", ErrAudit)
		}
		if !allowed {
			record.Outcome = queryaudit.OutcomeRefused
		} else {
			record.Outcome = queryaudit.OutcomeSent
		}
		if err := cfg.Audit(ctx, record); err != nil {
			return ErrAudit
		}
		if !allowed {
			if _, err := io.WriteString(client, refusedReply); err != nil {
				return err
			}
			// The rest of a transaction must not run without this command.
			if inMulti {
				return fmt.Errorf("%w: a command of a transaction is not allowed", ErrRefused)
			}
			continue
		}
		if _, err := server.Write(data); err != nil {
			return fmt.Errorf("%w: the server connection was lost", ErrRefused)
		}
		code, replyErr := copyReply(out, replies, 0)
		if replyErr == nil {
			replyErr = out.Flush()
		}
		result, err := queryaudit.NewRedisCommand(cfg.SessionId, cfg.ConnectionId, name, len(data), code)
		if err != nil {
			return fmt.Errorf("%w: cannot build the record", ErrAudit)
		}
		if replyErr != nil {
			result.Outcome, result.ErrorCode = queryaudit.OutcomeError, "other"
		}
		if err := cfg.Audit(ctx, result); err != nil {
			return ErrAudit
		}
		if replyErr != nil {
			return replyErr
		}
		switch {
		case name == "multi" && code == "":
			inMulti = true
		case name == "exec" || name == "discard":
			inMulti = false
		case name == "quit":
			return nil
		}
	}
}
