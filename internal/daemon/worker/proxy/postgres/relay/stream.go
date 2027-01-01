// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
)

const (
	// maxBody bounds a message the relay has to read to audit the session.
	maxBody = 1 << 20
	// maxPrefix is what is read of a Bind message to find its two names.
	maxPrefix = 4096
	maxName   = 1024
	// maxPending and maxNames bound the state kept for one connection.
	maxPending = 10_000
	maxNames   = 10_000

	// codeLost is recorded for a statement whose answer never arrived.
	codeLost = "08006"
	codeNone = "XX000"
)

var sqlstate = regexp.MustCompile(`^[0-9A-Z]{5}$`)

// errCopyFailed ends a session after the error it follows has reached the client.
var errCopyFailed = fmt.Errorf("%w: a copy failed after a Sync, so later answers cannot be matched", ErrRefused)

type opKind int

const (
	opQuery opKind = iota
	opParse
	opBind
	opExecute
	opClose
	opSync
	opDescribe
	// opCopyData and opCopyEnd mark copy messages sent before the server has
	// asked for them.
	opCopyData
	opCopyEnd
)

// op is a client message waiting for the server's answer.
type op struct {
	kind   opKind
	name   string // statement or portal
	from   string // statement a portal is bound to
	portal bool   // Close names a portal
	record queryaudit.Record
}

// tracker pairs client messages with server answers. Statement and portal names
// only change when the server confirms it, so a message the server rejects
// cannot change what a later execution is recorded as.
type tracker struct {
	cfg Config

	mu         sync.Mutex
	pending    []op
	statements map[string]queryaudit.Record
	portals    map[string]queryaudit.Record
	checked    map[string]bool // statements whose text passed inspection
	failure    string          // SQLSTATE of the current cycle
	skipping   bool            // the server discards messages up to the next Sync
	copying    bool            // the server is reading copy data
	// syncDropped is set while a Sync sent ahead of copy data is assumed to be
	// ignored by the server, and nothing has proved that it was.
	syncDropped bool
}

func (t *tracker) add(o op) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.copying {
		switch o.kind {
		case opCopyData:
			return nil
		case opCopyEnd:
			t.copying = false
			return nil
		case opSync:
			// The server ignores it, unless the copy has just failed. Which of
			// the two cannot be known here.
			return fmt.Errorf("%w: Sync during a copy", ErrRefused)
		}
	}
	if o.kind == opCopyData && len(t.pending) > 0 && t.pending[len(t.pending)-1].kind == opCopyData {
		return nil
	}
	if len(t.pending) >= maxPending {
		return fmt.Errorf("%w: too many messages without an answer", ErrRefused)
	}
	t.pending = append(t.pending, o)
	return nil
}

func (t *tracker) record(command, statement string) (queryaudit.Record, error) {
	r, err := queryaudit.New(t.cfg.SessionId, t.cfg.ConnectionId, queryaudit.Postgres, command, statement, "")
	if err != nil {
		return r, ErrAudit
	}
	return r, nil
}

func (t *tracker) write(ctx context.Context, r queryaudit.Record, code string) error {
	if code != "" {
		r.Outcome, r.ErrorCode = queryaudit.OutcomeError, code
	}
	if err := t.cfg.Audit(ctx, r); err != nil {
		return ErrAudit
	}
	return nil
}

// sent writes the record that must exist before a statement reaches the server,
// so that nothing runs while records cannot be written.
func (t *tracker) sent(ctx context.Context, r queryaudit.Record) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	r.Outcome = queryaudit.OutcomeSent
	return t.write(ctx, r, "")
}

func audited(k opKind) bool { return k == opQuery || k == opParse || k == opExecute }

// answer handles one server message. It returns an error when the message must
// not reach the client, except errCopyFailed, which ends the session after it.
func (t *tracker) answer(ctx context.Context, kind byte, body []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Copy messages outside a copy are ignored by the server.
	for len(t.pending) > 0 && (t.pending[0].kind == opCopyData || t.pending[0].kind == opCopyEnd) {
		t.pending = t.pending[1:]
	}
	var head opKind = -1
	if len(t.pending) > 0 {
		head = t.pending[0].kind
	}
	pop := func() op {
		o := t.pending[0]
		t.pending = t.pending[1:]
		return o
	}
	switch kind {
	case '1': // ParseComplete
		if head != opParse {
			return nil
		}
		o := pop()
		if err := t.store(t.statements, o.name, o.record); err != nil {
			return err
		}
		return t.write(ctx, o.record, "")
	case '2': // BindComplete
		if head != opBind {
			return nil
		}
		o := pop()
		r, ok := t.statements[o.from]
		if !ok {
			delete(t.portals, o.name)
			return nil
		}
		return t.store(t.portals, o.name, r)
	case '3': // CloseComplete
		if head != opClose {
			return nil
		}
		if o := pop(); o.portal {
			delete(t.portals, o.name)
		} else {
			delete(t.statements, o.name)
		}
	case 'C', 'I', 's': // CommandComplete, EmptyQueryResponse, PortalSuspended
		if kind == 'C' {
			// A copy completes only after the server has read all of its input.
			t.syncDropped = false
			defer t.forget(string(bytes.TrimRight(body, "\x00")))
		}
		if head != opExecute {
			return nil
		}
		o := pop()
		r, ok := t.portals[o.name]
		if !ok {
			// A portal the relay did not see being made, such as an SQL cursor.
			var err error
			if r, err = t.record(queryaudit.CommandExecute, ""); err != nil {
				return err
			}
		}
		r.Command = queryaudit.CommandExecute
		return t.write(ctx, r, "")
	case 'T', 'n': // RowDescription, NoData end the answer to a Describe
		if head == opDescribe {
			pop()
		}
	case 'G': // CopyInResponse
		return t.startCopy()
	case 'E':
		t.failure = errorCode(body)
		t.copying = false
		t.skipping = t.skipping || (head != -1 && head != opQuery)
		if t.syncDropped && len(t.pending) > 0 {
			// The server may have failed before it read the Sync, and then
			// answers it with a ReadyForQuery of its own. Record the failed
			// statement and let flush record the rest as unanswered.
			o := pop()
			t.failure = ""
			if err := t.write(ctx, t.executed(o), errorCode(body)); err != nil {
				return err
			}
			return errCopyFailed
		}
	case 'Z': // ReadyForQuery ends a query or a Sync
		code, skipping := t.failure, t.skipping
		t.failure, t.skipping, t.copying, t.syncDropped = "", false, false, false
		for len(t.pending) > 0 {
			o := pop()
			if o.kind == opBind {
				// Never confirmed, so what the portal holds is not known.
				delete(t.portals, o.name)
			}
			if audited(o.kind) {
				c := code
				if c == "" && o.kind != opQuery {
					c = codeNone
				}
				if err := t.write(ctx, t.executed(o), c); err != nil {
					return err
				}
			}
			if o.kind == opSync || (o.kind == opQuery && !skipping) {
				break
			}
		}
		// Portals end with their transaction.
		if len(body) == 1 && body[0] == 'I' {
			clear(t.portals)
		}
	}
	return nil
}

// executed is the record for o, taking an Execute's statement from its portal.
func (t *tracker) executed(o op) queryaudit.Record {
	if o.kind == opExecute {
		if r, ok := t.portals[o.name]; ok {
			r.Command = queryaudit.CommandExecute
			return r
		}
	}
	return o.record
}

// startCopy drops the messages that belong to the copy the server has begun for
// the first pending message. One Sync sent before the copy data, as extended
// protocol clients do, is ignored by the server unless the copy fails before the
// server reads it, so an error then ends the session. Any other order is refused.
func (t *tracker) startCopy() error {
	if len(t.pending) == 0 {
		return fmt.Errorf("%w: unexpected copy", ErrRefused)
	}
	rest := t.pending[1:]
	if len(rest) > 0 && rest[0].kind == opSync {
		rest = rest[1:]
		t.syncDropped = true
	}
	if len(rest) > 0 && rest[0].kind == opCopyData {
		rest = rest[1:]
	}
	switch {
	case len(rest) == 0:
		t.copying = true
	case rest[0].kind == opCopyEnd:
		rest = rest[1:]
	default:
		return fmt.Errorf("%w: unexpected message during a copy", ErrRefused)
	}
	t.pending = append(t.pending[:1:1], rest...)
	return nil
}

func (t *tracker) store(m map[string]queryaudit.Record, name string, r queryaudit.Record) error {
	if _, ok := m[name]; !ok && len(m) >= maxNames {
		return fmt.Errorf("%w: too many prepared statements or portals", ErrRefused)
	}
	m[name] = r
	return nil
}

// forget drops names that SQL commands may have redefined, so that later
// executions are recorded as unknown rather than as the old statement.
func (t *tracker) forget(tag string) {
	switch {
	case tag == "PREPARE", tag == "DO", tag == "CALL", strings.HasPrefix(tag, "DEALLOCATE"), strings.HasPrefix(tag, "DISCARD"):
		// The server discards every statement. Only the names it had
		// confirmed: a later Parse may be on its way. What one DEALLOCATE
		// discards is read from the statement, see discarded.
		if tag == "DEALLOCATE ALL" || tag == "DISCARD ALL" {
			for name := range t.statements {
				delete(t.checked, name)
			}
		}
		clear(t.statements)
		clear(t.portals)
	case tag == "DECLARE CURSOR", strings.HasPrefix(tag, "CLOSE CURSOR"):
		clear(t.portals)
	}
}

// flush records statements whose answer never arrived. They may have run.
func (t *tracker) flush(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	code := t.failure
	if code == "" {
		code = codeLost
	}
	var first error
	for _, o := range t.pending {
		if audited(o.kind) {
			if err := t.write(ctx, o.record, code); err != nil && first == nil {
				first = err
			}
		}
	}
	t.pending = nil
	return first
}

// errorCode returns the SQLSTATE of an ErrorResponse body.
func errorCode(body []byte) string {
	for len(body) > 1 {
		field := body[0]
		value, rest, ok := bytes.Cut(body[1:], []byte{0})
		if !ok {
			break
		}
		if field == 'C' && sqlstate.Match(value) {
			return string(value)
		}
		body = rest
	}
	return codeNone
}

func header(r io.Reader) ([5]byte, int, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return h, 0, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n < 4 || n > 1<<30 {
		return h, 0, fmt.Errorf("%w: malformed message", ErrRefused)
	}
	return h, int(n) - 4, nil
}

// forward writes the header and prefix, then copies the rest of the body.
func forward(w io.Writer, r io.Reader, h [5]byte, prefix []byte, size int) error {
	if _, err := w.Write(append(h[:], prefix...)); err != nil {
		return err
	}
	if rest := size - len(prefix); rest > 0 {
		if _, err := io.CopyN(w, r, int64(rest)); err != nil {
			return err
		}
	}
	return nil
}

func name(b []byte) (string, []byte, bool) {
	v, rest, ok := bytes.Cut(b, []byte{0})
	if !ok || len(v) > maxName {
		return "", nil, false
	}
	return string(v), rest, true
}

// fromClient forwards client messages, noting each one before the server can
// answer it. It returns nil when the client terminates.
func fromClient(ctx context.Context, client io.Reader, server io.Writer, t *tracker) error {
	malformed := fmt.Errorf("%w: malformed message", ErrRefused)
	for {
		h, size, err := header(client)
		if err != nil {
			return err
		}
		limit := 0
		switch h[0] {
		case 'Q', 'P', 'E', 'C':
			if size > maxBody {
				return fmt.Errorf("%w: message is too large to audit", ErrRefused)
			}
			limit = size
		case 'B':
			limit = min(size, maxPrefix)
			// The result formats of a Bind are at its end.
			if t.cfg.Mask != nil {
				if size > maxMasked {
					return fmt.Errorf("%w: message is too large to check", ErrRefused)
				}
				limit = size
			}
		case 'D', 'H', 'S', 'X', 'd', 'c', 'f':
		default:
			return fmt.Errorf("%w: message type is not supported", ErrRefused)
		}
		body := make([]byte, limit)
		if _, err := io.ReadFull(client, body); err != nil {
			return err
		}
		if t.cfg.Mask != nil {
			if err := checkMaskedRequest(h[0], body); err != nil {
				return err
			}
		}
		var o *op
		switch h[0] {
		case 'Q':
			text, rest, ok := bytes.Cut(body, []byte{0})
			if !ok || len(rest) != 0 {
				return malformed
			}
			if err := t.inspect(ctx, text, false); err != nil {
				return err
			}
			r, err := t.record(queryaudit.CommandQuery, string(text))
			if err != nil {
				return err
			}
			o = &op{kind: opQuery, record: r}
		case 'P':
			stmt, rest, ok := name(body)
			if !ok {
				return malformed
			}
			text, _, ok := bytes.Cut(rest, []byte{0})
			if !ok {
				return malformed
			}
			if err := t.inspect(ctx, text, true); err != nil {
				return err
			}
			if len(t.checked) >= maxNames {
				return fmt.Errorf("%w: too many prepared statements", ErrRefused)
			}
			t.inspected(stmt, true)
			r, err := t.record(queryaudit.CommandPrepare, string(text))
			if err != nil {
				return err
			}
			o = &op{kind: opParse, name: stmt, record: r}
		case 'B':
			portal, rest, ok := name(body)
			if !ok {
				return malformed
			}
			stmt, _, ok := name(rest)
			if !ok {
				return malformed
			}
			if t.cfg.Check != nil && !t.wasInspected(stmt) {
				if t.cfg.Uninspected != nil {
					t.cfg.Uninspected(ctx)
				}
				return blocked{"the prepared statement was not inspected"}
			}
			o = &op{kind: opBind, name: portal, from: stmt}
		case 'E':
			portal, _, ok := name(body)
			if !ok {
				return malformed
			}
			r, err := t.record(queryaudit.CommandExecute, "")
			if err != nil {
				return err
			}
			o = &op{kind: opExecute, name: portal, record: r}
		case 'C':
			if len(body) < 2 || (body[0] != 'S' && body[0] != 'P') {
				return malformed
			}
			target, _, ok := name(body[1:])
			if !ok {
				return malformed
			}
			if body[0] == 'S' {
				t.inspected(target, false)
			}
			o = &op{kind: opClose, name: target, portal: body[0] == 'P'}
		case 'S':
			o = &op{kind: opSync}
		case 'D':
			o = &op{kind: opDescribe}
		case 'd':
			o = &op{kind: opCopyData}
		case 'c', 'f':
			o = &op{kind: opCopyEnd}
		}
		if o != nil {
			if audited(o.kind) {
				if err := t.sent(ctx, o.record); err != nil {
					return err
				}
			}
			if err := t.add(*o); err != nil {
				return err
			}
		}
		if err := forward(server, client, h, body, size); err != nil {
			return err
		}
		if h[0] == 'X' {
			return nil
		}
	}
}

// fromServer forwards server messages after their audit records are written.
func fromServer(ctx context.Context, server io.Reader, client io.Writer, t *tracker) error {
	for {
		h, size, err := header(server)
		if err != nil {
			return err
		}
		limit := 0
		switch h[0] {
		case 'E', 'C', 'Z':
			if size > maxBody {
				return fmt.Errorf("%w: message from the server is too large", ErrRefused)
			}
			limit = size
		case 'W':
			return fmt.Errorf("%w: replication is not supported", ErrRefused)
		}
		if t.cfg.Mask != nil {
			// Every message is read whole, so that it can be masked.
			if size > maxMasked {
				return fmt.Errorf("%w: message from the server is too large to mask", ErrRefused)
			}
			limit = size
		}
		body := make([]byte, limit)
		if _, err := io.ReadFull(server, body); err != nil {
			return err
		}
		end := t.answer(ctx, h[0], body)
		if end != nil && !errors.Is(end, errCopyFailed) {
			return end
		}
		if t.cfg.Mask != nil {
			if body, err = maskMessage(t.cfg.Mask, h[0], body); err != nil {
				return err
			}
			size = len(body)
			binary.BigEndian.PutUint32(h[1:], uint32(size+4))
			// The counts are written when an answer ends.
			if h[0] == 'Z' {
				if err := t.cfg.Mask.Flush(); err != nil {
					return err
				}
			}
		}
		if err := forward(client, server, h, body, size); err != nil {
			return err
		}
		if end != nil {
			return end
		}
	}
}

func relay(ctx context.Context, client, server net.Conn, cfg Config) error {
	t := &tracker{cfg: cfg, statements: map[string]queryaudit.Record{}, portals: map[string]queryaudit.Record{}, checked: map[string]bool{}}
	type result struct {
		client bool
		err    error
	}
	done := make(chan result, 2)
	go func() { done <- result{true, fromClient(ctx, client, server, t)} }()
	go func() { done <- result{false, fromServer(ctx, server, client, t)} }()
	first := <-done
	var stopped blocked
	if first.client && errors.As(first.err, &stopped) {
		// Nothing more is taken from the server, and then, with no other writer
		// left, the client is told.
		_ = server.Close()
		_ = client.SetWriteDeadline(time.Now().Add(refusalTimeout))
		if second := <-done; errors.Is(second.err, ErrAudit) {
			first.err = second.err
		}
		_ = client.SetWriteDeadline(time.Now().Add(refusalTimeout))
		refuse(client, stopped.refusal)
		_ = client.Close()
	} else if first.client && first.err == nil {
		// Terminate was sent: let the answers to earlier messages arrive.
		second := <-done
		_ = client.Close()
		_ = server.Close()
		first.err = nil
		if errors.Is(second.err, ErrAudit) {
			first.err = second.err
		}
	} else {
		_ = client.Close()
		_ = server.Close()
		// An audit failure on either side is the error to report.
		if second := <-done; errors.Is(second.err, ErrAudit) {
			first.err = second.err
		}
	}
	// The records must be written even when ctx ended the connection.
	if err := t.flush(context.WithoutCancel(ctx)); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if first.err == io.EOF {
		return nil
	}
	return first.err
}
