// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package relay serves one client connection of a SQL Server session on the
// worker (docs/rfc/mssql-targets.md): it signs in to the server with the
// injected credential over verified TLS, passes the allowed commands on one at
// a time and writes a query audit record before each is sent and another with
// its result. With Config.Check set, each command is inspected before it is
// recorded as sent (docs/rfc/database-guardrails.md). It applies no masking, so
// a handler must refuse a session that requires it.
//
// It fails closed: the connection ends when the login cannot be made, when a
// message is not understood or not allowed, and when an audit record cannot be
// written.
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mssql/tds"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
)

const (
	// maxMessage bounds one client command, maxLogin the login messages.
	maxMessage = 16 << 20
	maxLogin   = 64 << 10
	// defaultLoginTimeout bounds the client's login and the sign-in to the
	// server together.
	defaultLoginTimeout = 30 * time.Second
)

var (
	// ErrRefused means the connection was ended because something is not
	// accepted.
	ErrRefused = errors.New("mssql session refused")
	// ErrAudit means a query audit record could not be written.
	ErrAudit = errors.New("mssql query audit failed")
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
	// Check decides whether a statement may be sent, and what a client is told
	// when not. Nil for a session without guardrail rules.
	Check func(ctx context.Context, statement []byte) (refusal string, blocked bool)
	// Uninspected records the refusal of a command that cannot be inspected. It
	// is required with Check.
	Uninspected func(ctx context.Context)
	// loginTimeout replaces defaultLoginTimeout in tests.
	loginTimeout time.Duration
}

// Serve handles the client connection until either side ends it or ctx is done.
// It closes client.
func Serve(ctx context.Context, client net.Conn, cfg Config) error {
	if client == nil {
		return fmt.Errorf("%w: no client connection", ErrRefused)
	}
	defer client.Close()
	if cfg.Dial == nil || cfg.Audit == nil || cfg.User == "" || cfg.Password == "" ||
		(cfg.Check != nil && cfg.Uninspected == nil) {
		return fmt.Errorf("%w: a dialer, an auditor and a credential are required", ErrRefused)
	}
	if _, err := queryaudit.New(cfg.SessionId, cfg.ConnectionId, queryaudit.MSSQL, queryaudit.CommandQuery, "", ""); err != nil {
		return fmt.Errorf("%w: invalid session or connection id", ErrRefused)
	}
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	timeout := cfg.loginTimeout
	if timeout <= 0 {
		timeout = defaultLoginTimeout
	}
	deadline := time.Now().Add(timeout)
	if err := client.SetDeadline(deadline); err != nil {
		return fmt.Errorf("%w: cannot bound the login", ErrRefused)
	}
	login, err := readClientLogin(client)
	if err != nil {
		return err
	}
	loginCtx, loginDone := context.WithDeadline(ctx, deadline)
	defer loginDone()
	raw, err := cfg.Dial(loginCtx)
	if err != nil {
		return fmt.Errorf("%w: cannot reach the server", ErrRefused)
	}
	defer raw.Close()
	stopServer := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopServer()
	if err := raw.SetDeadline(deadline); err != nil {
		return fmt.Errorf("%w: cannot bound the sign-in", ErrRefused)
	}
	server, answer, packetSize, err := signIn(loginCtx, raw, cfg, login)
	if err != nil {
		// The client is told even when the time for the sign-in is up.
		_ = client.SetDeadline(time.Now().Add(time.Second))
		_ = tds.WriteMessage(client, tds.TypeResponse, 0, tds.LoginFailed(), tds.DefaultPacketSize)
		return err
	}
	if err := tds.WriteMessage(client, tds.TypeResponse, 0, answer, packetSize); err != nil {
		return err
	}
	if err := errors.Join(client.SetDeadline(time.Time{}), raw.SetDeadline(time.Time{})); err != nil {
		return fmt.Errorf("%w: cannot lift the login time limit", ErrRefused)
	}
	err = run(ctx, cfg, client, server, packetSize)
	if ctx.Err() != nil && !errors.Is(err, ErrAudit) {
		return ctx.Err()
	}
	return err
}

// readClientLogin answers the client's PRELOGIN, declining TLS and MARS, and
// reads its login.
func readClientLogin(client net.Conn) (*tds.Login, error) {
	m, err := tds.ReadMessage(client, maxLogin)
	if err != nil || m.Type != tds.TypePreLogin {
		return nil, fmt.Errorf("%w: no PRELOGIN from the client", ErrRefused)
	}
	if _, err := tds.ParsePreLogin(m.Payload); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	answer := tds.PreLogin(
		tds.PreLoginOption{Token: tds.PreLoginVersion, Data: []byte{16, 0, 0, 0, 0, 0}},
		tds.PreLoginOption{Token: tds.PreLoginEncryption, Data: []byte{tds.EncryptNotSup}},
		tds.PreLoginOption{Token: tds.PreLoginInstance, Data: []byte{0}},
		tds.PreLoginOption{Token: tds.PreLoginThreadId},
		tds.PreLoginOption{Token: tds.PreLoginMARS, Data: []byte{0}},
	)
	if err := tds.WriteMessage(client, tds.TypeResponse, 0, answer, tds.DefaultPacketSize); err != nil {
		return nil, err
	}
	if m, err = tds.ReadMessage(client, maxLogin); err != nil || m.Type != tds.TypeLogin7 {
		return nil, fmt.Errorf("%w: no login from the client", ErrRefused)
	}
	login, err := tds.ParseLogin(m.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return login, nil
}

// signIn logs in to the server on raw. It returns the encrypted connection,
// the server's login response and the packet size to use.
func signIn(ctx context.Context, raw net.Conn, cfg Config, login *tds.Login) (net.Conn, []byte, int, error) {
	fail := func(what string) (net.Conn, []byte, int, error) {
		return nil, nil, 0, fmt.Errorf("%w: %s", ErrRefused, what)
	}
	prelogin := tds.PreLogin(
		tds.PreLoginOption{Token: tds.PreLoginVersion, Data: []byte{0, 0, 0, 0, 0, 0}},
		tds.PreLoginOption{Token: tds.PreLoginEncryption, Data: []byte{tds.EncryptOn}},
		tds.PreLoginOption{Token: tds.PreLoginInstance, Data: []byte{0}},
		tds.PreLoginOption{Token: tds.PreLoginThreadId, Data: []byte{0, 0, 0, 0}},
		tds.PreLoginOption{Token: tds.PreLoginMARS, Data: []byte{0}},
	)
	if err := tds.WriteMessage(raw, tds.TypePreLogin, 0, prelogin, tds.DefaultPacketSize); err != nil {
		return fail("cannot write to the server")
	}
	m, err := tds.ReadMessage(raw, maxLogin)
	if err != nil || m.Type != tds.TypeResponse {
		return fail("no PRELOGIN from the server")
	}
	options, err := tds.ParsePreLogin(m.Payload)
	if err != nil {
		return fail("invalid PRELOGIN from the server")
	}
	if e := options[tds.PreLoginEncryption]; len(e) != 1 || e[0] != tds.EncryptOn && e[0] != tds.EncryptReq {
		return fail("the server does not offer encryption")
	}
	server, err := tds.StartTLS(ctx, raw, cfg.CAPEM, cfg.ServerName)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	message, err := login.Encode(cfg.User, cfg.Password)
	if err != nil {
		return fail("cannot build the login")
	}
	if err := tds.WriteMessage(server, tds.TypeLogin7, 0, message, tds.DefaultPacketSize); err != nil {
		return fail("cannot write the login")
	}
	if m, err = tds.ReadMessage(server, maxLogin); err != nil || m.Type != tds.TypeResponse {
		return fail("no login response from the server")
	}
	packetSize, err := tds.LoginResponse(m.Payload)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if packetSize == 0 {
		packetSize = login.PacketSize
	}
	return server, m.Payload, packetSize, nil
}

type received[T any] struct {
	v   T
	err error
}

// receive reads from a side until it fails or done is closed.
func receive[T any](done <-chan struct{}, read func() (T, error)) <-chan received[T] {
	c := make(chan received[T])
	go func() {
		for {
			v, err := read()
			select {
			case c <- received[T]{v, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return c
}

// run relays commands and responses. A command is sent only when the server
// has answered the one before; only a cancel may come in between.
func run(ctx context.Context, cfg Config, client, server net.Conn, packetSize int) error {
	done := make(chan struct{})
	defer close(done)
	commands := receive(done, func() (*tds.Message, error) { return tds.ReadMessage(client, maxMessage) })
	responses := receive(done, func() (tds.Packet, error) { return tds.ReadPacket(server) })

	var (
		// pending is the record of the command the server is answering.
		pending               *queryaudit.Record
		answering, cancelling bool
		tail                  []byte
	)
	for {
		select {
		case c := <-commands:
			if errors.Is(c.err, io.EOF) {
				return nil
			}
			if c.err != nil {
				return fmt.Errorf("%w: unreadable client message", ErrRefused)
			}
			m := c.v
			if m.Type == tds.TypeAttention {
				if cancelling || len(m.Payload) != 0 {
					return fmt.Errorf("%w: unexpected cancel", ErrRefused)
				}
				cancelling, answering = true, true
				if err := tds.WriteMessage(server, tds.TypeAttention, 0, nil, tds.DefaultPacketSize); err != nil {
					return err
				}
				continue
			}
			if answering {
				return fmt.Errorf("%w: a command before the response to the last one", ErrRefused)
			}
			// Before the command is recorded as sent.
			if err := inspect(ctx, cfg, client, m, packetSize); err != nil {
				return err
			}
			record, err := newRecord(cfg, m)
			if err != nil {
				return err
			}
			sent := record
			sent.Outcome = queryaudit.OutcomeSent
			if err := cfg.Audit(ctx, sent); err != nil {
				return fmt.Errorf("%w: %w", ErrAudit, err)
			}
			pending, answering = &record, true
			if err := tds.WriteMessage(server, m.Type, m.Status, m.Payload, packetSize); err != nil {
				return err
			}
		case r := <-responses:
			if errors.Is(r.err, io.EOF) && !answering {
				return nil
			}
			if r.err != nil || !answering || r.v.Type() != tds.TypeResponse {
				return fmt.Errorf("%w: unexpected data from the server", ErrRefused)
			}
			p := r.v
			tail = append(tail, p.Payload()...)
			tail = tail[max(0, len(tail)-tds.DoneLen):]
			if p.Status()&tds.StatusEOM != 0 {
				status, err := tds.DoneStatus(tail)
				if err != nil {
					return fmt.Errorf("%w: %w", ErrRefused, err)
				}
				tail = tail[:0]
				if pending != nil {
					if status&(tds.DoneError|tds.DoneSrvError|tds.DoneAttention) != 0 {
						pending.Outcome = queryaudit.OutcomeError
					}
					if err := cfg.Audit(ctx, *pending); err != nil {
						return fmt.Errorf("%w: %w", ErrAudit, err)
					}
					pending = nil
				}
				// A cancel is answered by a DONE that says so, in this
				// response or in one of its own.
				if status&tds.DoneAttention != 0 {
					cancelling = false
				}
				answering = cancelling
			}
			if _, err := client.Write(p); err != nil {
				return err
			}
		}
	}
}

// newRecord parses a client message and builds its record.
func newRecord(cfg Config, m *tds.Message) (queryaudit.Record, error) {
	c, err := parseCommand(m)
	if err != nil {
		return queryaudit.Record{}, fmt.Errorf("%w: command not allowed or not understood", ErrRefused)
	}
	r, err := queryaudit.New(cfg.SessionId, cfg.ConnectionId, queryaudit.MSSQL, c.kind, c.statement, "")
	if err != nil {
		return queryaudit.Record{}, fmt.Errorf("%w: cannot record the command", ErrRefused)
	}
	if c.verb != "" {
		r.Verb = c.verb
	}
	return r, nil
}
