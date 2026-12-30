// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package relay serves one client connection of a MongoDB session on the worker
// (docs/rfc/mongodb-targets.md): it signs in to the server with the injected
// credential over verified TLS, answers the client's handshake itself, passes
// the allowed commands on one at a time and writes one audit record per
// command.
//
// It fails closed: the connection ends when the login cannot be made, when a
// message is not understood and when an audit record cannot be written. A
// command that is not allowed is answered with an error and not passed on.
package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mongodb/wire"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
)

const (
	loginTimeout = 30 * time.Second

	// codeUnauthorized is what a refused command is answered with.
	codeUnauthorized = int32(13)
	// codeLost is recorded when a command was sent and no reply came.
	codeLost = "6"
)

var (
	// ErrRefused means the connection was ended because something is not
	// accepted.
	ErrRefused = errors.New("mongodb session refused")
	// ErrServer means the server answered the login with an error.
	ErrServer = errors.New("mongodb server rejected the login")
	// ErrAudit means a query audit record could not be written.
	ErrAudit = errors.New("mongodb query audit failed")
)

// allowed are the commands passed to the server. None of them changes who is
// logged in, or a user or a role.
var allowed = map[string]bool{
	"abortTransaction": true, "aggregate": true, "buildInfo": true, "buildinfo": true,
	"collMod": true, "collStats": true, "commitTransaction": true, "connectionStatus": true,
	"count": true, "create": true, "createIndexes": true, "dbStats": true, "delete": true,
	"distinct": true, "drop": true, "dropDatabase": true, "dropIndexes": true,
	"endSessions": true, "explain": true, "find": true, "findAndModify": true, "getMore": true,
	"insert": true, "killCursors": true, "listCollections": true, "listDatabases": true,
	"listIndexes": true, "ping": true, "renameCollection": true, "update": true,
}

// refusedFields are top level fields that ask the server to act as someone
// else.
var refusedFields = []string{"$audit", "$tenant", "$impersonat"}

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

type session struct {
	cfg    Config
	client io.ReadWriter
	server *server
	// lastID numbers the replies made here.
	lastID int32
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
	if _, err := queryaudit.NewCommand(cfg.SessionId, cfg.ConnectionId, "ping", 0, ""); err != nil {
		return fmt.Errorf("%w: invalid session or connection id", ErrRefused)
	}
	if cfg.User == "" || cfg.Password == "" || strings.ContainsRune(cfg.User, 0) {
		return fmt.Errorf("%w: a user name and a password are required", ErrRefused)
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
	loginCtx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	stopLogin := context.AfterFunc(loginCtx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	srv, err := login(loginCtx, raw, &tls.Config{RootCAs: roots, ServerName: cfg.ServerName, MinVersion: tls.VersionTLS12}, cfg.User, cfg.Password)
	if !stopLogin() && err == nil {
		err = fmt.Errorf("%w: the login took too long", ErrRefused)
	}
	if err != nil {
		return err
	}
	s := &session{cfg: cfg, client: client, server: srv}
	err = s.run(ctx)
	if ctx.Err() != nil && !errors.Is(err, ErrAudit) {
		return ctx.Err()
	}
	return err
}

// run handles one message at a time and returns when the client closes.
func (s *session) run(ctx context.Context) error {
	for {
		m, err := wire.Read(s.client, wire.MaxMessage)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		switch m.OpCode {
		case wire.OpQuery:
			err = s.query(m)
		case wire.OpMsg:
			err = s.message(ctx, m)
		default:
			err = fmt.Errorf("%w: opcode is not supported", ErrRefused)
		}
		if err != nil {
			return err
		}
	}
}

func isHello(name string) bool { return name == "hello" || name == "isMaster" || name == "ismaster" }

// query answers the legacy handshake. Nothing else is accepted this way.
func (s *session) query(m wire.Message) error {
	q, err := wire.ParseQuery(m.Body)
	if err != nil {
		return err
	}
	els, err := wire.Elements(q.Document)
	if err != nil {
		return err
	}
	if q.Collection != "admin.$cmd" || len(els) == 0 || !isHello(els[0].Name) {
		return fmt.Errorf("%w: only the handshake may use OP_QUERY", ErrRefused)
	}
	s.lastID++
	return wire.Write(s.client, wire.Message{
		RequestID: s.lastID, ResponseTo: m.RequestID, OpCode: wire.OpReply,
		Body: wire.ReplyBody(s.hello().Encode()),
	})
}

// hello describes the relay as one server with no authentication. It offers no
// compression, no authentication mechanism and no streaming.
func (s *session) hello() wire.Doc {
	l := s.server.limits
	d := wire.Doc{
		{Name: "helloOk", Value: true},
		{Name: "ismaster", Value: true},
		{Name: "isWritablePrimary", Value: true},
		{Name: "maxBsonObjectSize", Value: l.maxBSON},
		{Name: "maxMessageSizeBytes", Value: l.maxMessage},
		{Name: "maxWriteBatchSize", Value: l.maxBatch},
		{Name: "localTime", Value: wire.DateTime(time.Now().UnixMilli())},
		{Name: "logicalSessionTimeoutMinutes", Value: l.sessionMinutes},
		{Name: "connectionId", Value: int32(1)},
		{Name: "minWireVersion", Value: l.minWire},
		{Name: "maxWireVersion", Value: l.maxWire},
		{Name: "readOnly", Value: false},
	}
	if l.mongos {
		d = append(d, wire.Field{Name: "msg", Value: "isdbgrid"})
	}
	return append(d, wire.Field{Name: "ok", Value: float64(1)})
}

// reply sends the client a document made here.
func (s *session) reply(to int32, doc wire.Doc) error {
	s.lastID++
	return wire.Write(s.client, wire.Message{RequestID: s.lastID, ResponseTo: to, OpCode: wire.OpMsg, Body: wire.DocBody(doc.Encode())})
}

func (s *session) message(ctx context.Context, m wire.Message) error {
	msg, err := wire.ParseMsg(m.Body)
	if err != nil {
		return err
	}
	els, err := wire.Elements(msg.Body)
	if err != nil {
		return err
	}
	if len(els) == 0 {
		return fmt.Errorf("%w: empty command", ErrRefused)
	}
	name := els[0].Name
	if msg.Flags&wire.FlagMoreToCome != 0 {
		// The client waits for no reply. Drivers end their sessions this way as
		// they close, which the server does on its own in time.
		if name == "endSessions" {
			return nil
		}
		return fmt.Errorf("%w: unacknowledged commands are not supported", ErrRefused)
	}
	if isHello(name) {
		return s.reply(m.RequestID, s.hello())
	}
	permitted := allowed[name]
	for _, e := range els {
		for _, f := range refusedFields {
			if strings.HasPrefix(e.Name, f) {
				permitted = false
			}
		}
	}
	record, err := queryaudit.NewCommand(s.cfg.SessionId, s.cfg.ConnectionId, name, m.Len(), "")
	if err != nil {
		return ErrAudit
	}
	if !permitted {
		record.Outcome = queryaudit.OutcomeRefused
		if err := s.write(ctx, record); err != nil {
			return err
		}
		return s.reply(m.RequestID, wire.Doc{
			{Name: "ok", Value: float64(0)},
			{Name: "errmsg", Value: "this command is not allowed through hadd"},
			{Name: "code", Value: codeUnauthorized},
			{Name: "codeName", Value: "Unauthorized"},
		})
	}

	// Nothing may run while records cannot be written, so a record exists before
	// the command reaches the server.
	sent := record
	sent.Outcome = queryaudit.OutcomeSent
	if err := s.write(ctx, sent); err != nil {
		return err
	}
	// The flags are cleared, so the server sends one reply and no more.
	out := wire.Message{RequestID: m.RequestID, OpCode: wire.OpMsg, Body: wire.MsgBody(0, msg.Sections)}
	if err := wire.Write(s.server.conn, out); err != nil {
		return s.lost(ctx, record, fmt.Errorf("%w: the server connection was lost", ErrRefused))
	}
	doc, reply, err := readReply(s.server.conn, m.RequestID, wire.MaxMessage)
	if err != nil {
		return s.lost(ctx, record, err)
	}
	if code := replyCode(doc); code != "" {
		record.Outcome, record.ErrorCode = queryaudit.OutcomeError, code
	}
	if err := s.write(ctx, record); err != nil {
		return err
	}
	return wire.Write(s.client, reply)
}

func (s *session) write(ctx context.Context, r queryaudit.Record) error {
	// The record must be written even when ctx ended the connection.
	if err := s.cfg.Audit(context.WithoutCancel(ctx), r); err != nil {
		return ErrAudit
	}
	return nil
}

// lost records a command that was sent but not answered, as it may have run.
func (s *session) lost(ctx context.Context, record queryaudit.Record, cause error) error {
	record.Outcome, record.ErrorCode = queryaudit.OutcomeError, codeLost
	if err := s.write(ctx, record); err != nil {
		return err
	}
	return cause
}

// readReply reads the one reply to request id and returns its document.
func readReply(r io.Reader, id int32, limit int) ([]byte, wire.Message, error) {
	m, err := wire.Read(r, limit)
	if err != nil {
		return nil, m, fmt.Errorf("%w: cannot read the reply of the server", ErrRefused)
	}
	if m.OpCode != wire.OpMsg || m.ResponseTo != id {
		return nil, m, fmt.Errorf("%w: unexpected reply from the server", ErrRefused)
	}
	msg, err := wire.ParseMsg(m.Body)
	if err != nil || msg.Flags&wire.FlagMoreToCome != 0 {
		return nil, m, fmt.Errorf("%w: unexpected reply from the server", ErrRefused)
	}
	return msg.Body, m, nil
}

// replyCode returns the error code of a reply, or nothing on success. A reply
// that does not say it succeeded counts as a failure.
func replyCode(doc []byte) string {
	code := func(d []byte) string {
		if e, ok := wire.Lookup(d, "code"); ok {
			if n, ok := e.Int(); ok && n >= 0 && n < 1e10 {
				return strconv.FormatInt(n, 10)
			}
		}
		// 8 is UnknownError.
		return "8"
	}
	ok, _ := wire.Lookup(doc, "ok")
	if n, valid := ok.Int(); !valid || n != 1 {
		return code(doc)
	}
	// Writes report their failures inside a successful reply.
	if e, found := wire.Lookup(doc, "writeErrors"); found && e.Type == wire.TypeArray {
		items, err := wire.Elements(e.Value)
		if err != nil {
			return "8"
		}
		if len(items) > 0 {
			return code(items[0].Value)
		}
	}
	if e, found := wire.Lookup(doc, "writeConcernError"); found {
		return code(e.Value)
	}
	return ""
}
