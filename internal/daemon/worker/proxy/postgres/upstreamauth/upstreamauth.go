// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package upstreamauth logs in to a PostgreSQL server with a credential the
// client never sees. It is the upstream half of credential injection for a
// PostgreSQL proxy. Nothing calls it yet.
//
// It fails closed. A password is only proven with SCRAM-SHA-256, or with MD5
// when the caller opts in. A cleartext password request is refused, and so is
// a server that reports success without asking for the password or without
// proving that it knows it. Errors never contain the password.
//
// The package does not set up TLS. The caller passes a connection that is
// already protected as its policy requires.
package upstreamauth

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

const (
	// maxMessageBody bounds a single message received during the login.
	maxMessageBody = 64 * 1024
	// maxMessages bounds the messages received before the server is ready.
	maxMessages = 256

	mechanism = "SCRAM-SHA-256"
)

var (
	// ErrRefused means the server asked for, or did, something this package
	// does not accept.
	ErrRefused = errors.New("postgres login refused")
	// ErrServer means the server answered the login with an error.
	ErrServer = errors.New("postgres server rejected the login")
)

// Config is the login to perform.
type Config struct {
	User     string
	Password string
	// Database defaults on the server to the user name when empty.
	Database string
	// AllowMD5 accepts the weak MD5 method, which does not authenticate the
	// server.
	AllowMD5 bool
	// Parameters are further startup parameters to send. They cannot name the
	// user or database, or ask for replication.
	Parameters map[string]string
}

// Session is a logged in connection that is ready for queries.
type Session struct {
	// Frontend reads and writes the connection. Keep using it, as it may hold
	// buffered data.
	Frontend *pgproto3.Frontend
	// Parameters are the ParameterStatus values the server sent.
	Parameters map[string]string
	// ProcessID and SecretKey identify the backend for a cancel request. The
	// key is a secret of this session.
	ProcessID uint32
	SecretKey []byte
	// TxStatus is the transaction status of ReadyForQuery.
	TxStatus byte
}

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRefused}, args...)...)
}

func (c Config) validate() error {
	switch {
	case c.User == "":
		return refused("no user name")
	case c.Password == "":
		return refused("no password")
	case strings.ContainsRune(c.User, 0), strings.ContainsRune(c.Password, 0), strings.ContainsRune(c.Database, 0):
		// A NUL ends a string on the wire and would change the message.
		return refused("a login value contains NUL")
	}
	for k, v := range c.Parameters {
		switch strings.ToLower(k) {
		case "", "user", "database", "replication", "options":
			return refused("a startup parameter is not allowed")
		}
		if strings.ContainsRune(k, 0) || strings.ContainsRune(v, 0) {
			return refused("a login value contains NUL")
		}
	}
	return nil
}

// Login sends the startup message on conn and authenticates. It returns when the
// server is ready for queries. On error the connection is not usable and the
// caller must close it. The deadline of conn is cleared on success.
func Login(ctx context.Context, conn net.Conn, cfg Config) (_ *Session, retErr error) {
	if conn == nil {
		return nil, refused("no connection")
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Cancellation and the deadline of ctx interrupt reads and writes.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() && retErr == nil {
			retErr = ctx.Err()
		}
		if retErr != nil && ctx.Err() != nil {
			retErr = fmt.Errorf("postgres login: %w", ctx.Err())
		}
	}()

	fe := pgproto3.NewFrontend(conn, conn)
	fe.SetMaxBodyLen(maxMessageBody)

	params := map[string]string{"user": cfg.User}
	if cfg.Database != "" {
		params["database"] = cfg.Database
	}
	for k, v := range cfg.Parameters {
		params[k] = v
	}
	if err := send(fe, &pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersion30, Parameters: params}); err != nil {
		return nil, err
	}

	s := &Session{Frontend: fe, Parameters: map[string]string{}}
	var (
		scram         *scramClient
		asked         bool // the server asked for the password
		serverProven  bool // the SCRAM server signature was verified
		authenticated bool // AuthenticationOk was accepted
	)
	for range maxMessages {
		msg, err := fe.Receive()
		if err != nil {
			return nil, fmt.Errorf("postgres login: reading from server: %w", err)
		}
		switch m := msg.(type) {
		case *pgproto3.NoticeResponse:
			// Allowed at any time; the text is not used.

		case *pgproto3.ErrorResponse:
			// Only the SQLSTATE is passed on. The text is server controlled.
			return nil, fmt.Errorf("%w (SQLSTATE %q)", ErrServer, m.Code)

		case *pgproto3.AuthenticationCleartextPassword:
			return nil, refused("the server asked for a cleartext password")

		case *pgproto3.AuthenticationMD5Password:
			if asked || authenticated {
				return nil, refused("unexpected authentication request")
			}
			if !cfg.AllowMD5 {
				return nil, refused("the server asked for MD5 authentication, which is not allowed")
			}
			asked = true
			if err := send(fe, &pgproto3.PasswordMessage{Password: md5Response(cfg.User, cfg.Password, m.Salt)}); err != nil {
				return nil, err
			}

		case *pgproto3.AuthenticationSASL:
			if asked || authenticated {
				return nil, refused("unexpected authentication request")
			}
			if !contains(m.AuthMechanisms, mechanism) {
				return nil, refused("the server does not offer %s", mechanism)
			}
			asked = true
			if scram, err = newScramClient(cfg.Password); err != nil {
				return nil, err
			}
			if err := send(fe, &pgproto3.SASLInitialResponse{AuthMechanism: mechanism, Data: scram.clientFirst()}); err != nil {
				return nil, err
			}

		case *pgproto3.AuthenticationSASLContinue:
			if scram == nil || scram.sentFinal() || authenticated {
				return nil, refused("unexpected authentication request")
			}
			final, err := scram.clientFinal(m.Data)
			if err != nil {
				return nil, err
			}
			if err := send(fe, &pgproto3.SASLResponse{Data: final}); err != nil {
				return nil, err
			}

		case *pgproto3.AuthenticationSASLFinal:
			if scram == nil || !scram.sentFinal() || serverProven || authenticated {
				return nil, refused("unexpected authentication request")
			}
			if err := scram.verify(m.Data); err != nil {
				return nil, err
			}
			serverProven = true

		case *pgproto3.AuthenticationOk:
			switch {
			case authenticated:
				return nil, refused("unexpected authentication request")
			case !asked:
				return nil, refused("the server did not ask for the password")
			case scram != nil && !serverProven:
				return nil, refused("the server did not prove that it knows the password")
			}
			authenticated = true

		case *pgproto3.ParameterStatus:
			if !authenticated {
				return nil, refused("unexpected message before authentication")
			}
			s.Parameters[m.Name] = m.Value

		case *pgproto3.BackendKeyData:
			if !authenticated {
				return nil, refused("unexpected message before authentication")
			}
			s.ProcessID = m.ProcessID
			s.SecretKey = append([]byte(nil), m.SecretKey...)

		case *pgproto3.ReadyForQuery:
			if !authenticated {
				return nil, refused("unexpected message before authentication")
			}
			s.TxStatus = m.TxStatus
			if err := conn.SetDeadline(time.Time{}); err != nil {
				return nil, fmt.Errorf("postgres login: %w", err)
			}
			return s, nil

		default:
			return nil, refused("unexpected message %T", msg)
		}
	}
	return nil, refused("too many messages during the login")
}

func send(fe *pgproto3.Frontend, msg pgproto3.FrontendMessage) error {
	fe.Send(msg)
	if err := fe.Flush(); err != nil {
		return fmt.Errorf("postgres login: writing to server: %w", err)
	}
	return nil
}

// md5Response is the password message of the MD5 method, as the protocol
// defines it.
func md5Response(user, password string, salt [4]byte) string {
	inner := md5.Sum([]byte(password + user))
	outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt[:]...))
	return "md5" + hex.EncodeToString(outer[:])
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
