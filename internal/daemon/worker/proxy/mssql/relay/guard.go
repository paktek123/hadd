// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mssql/tds"
)

// ErrBlocked means a guardrail rule, or the lack of an inspection, stopped a
// command and ended the connection.
var ErrBlocked = fmt.Errorf("%w: a statement was blocked", ErrRefused)

const (
	// uninspectedRefusal is what a client is told when its command cannot be
	// inspected.
	uninspectedRefusal = "the command cannot be inspected and guardrail rules apply to this target"
	// refusalTimeout bounds how long a client has to take a refusal.
	refusalTimeout = 5 * time.Second
)

// inspect asks the guardrails about a client message. A message that is not
// fully understood is refused. The client is told why, and ErrBlocked is
// returned.
func inspect(ctx context.Context, cfg Config, client net.Conn, m *tds.Message, packetSize int) error {
	if cfg.Check == nil {
		return nil
	}
	var refusal string
	statement, ok := inspectable(m)
	switch {
	case !ok:
		cfg.Uninspected(ctx)
		refusal = uninspectedRefusal
	case statement == "":
		return nil
	default:
		var blocked bool
		if refusal, blocked = cfg.Check(ctx, []byte(statement)); !blocked {
			return nil
		}
	}
	_ = client.SetWriteDeadline(time.Now().Add(refusalTimeout))
	_ = tds.WriteMessage(client, tds.TypeResponse, 0, tds.Refused(refusal), packetSize)
	return ErrBlocked
}

// inspectable returns the statement a message carries, or "" for a message
// that cannot carry one. ok is false unless the whole message was understood:
// a SQL batch, a transaction request, or a single call of sp_executesql,
// sp_prepare or sp_prepexec with parameters that can all be read.
func inspectable(m *tds.Message) (statement string, ok bool) {
	c, err := parseCommand(m)
	if err != nil {
		return "", false
	}
	body := m.Payload[binary.LittleEndian.Uint32(m.Payload):]
	switch m.Type {
	case tds.TypeTransManager:
		return "", true
	case tds.TypeSQLBatch:
		// Text that does not survive decoding is not what the server reads.
		return c.statement, bytes.Equal(tds.UCS2(c.statement), body)
	case tds.TypeRPC:
		return inspectableRPC(body)
	}
	return "", false
}

// maxParameterName is the length of the longest parameter name, in
// characters. A longer length byte is the separator of another call.
const maxParameterName = 127

// inspectableRPC reads a whole RPC message. The server runs every call of a
// message, so a message with a second call, or with anything that cannot be
// read, is refused.
func inspectableRPC(b []byte) (string, bool) {
	r := &reader{b: b}
	var proc uint16
	switch n := r.uint16(); {
	case n == 0xffff:
		proc = r.uint16()
	case n > 0 && n <= 776:
		name, err := tds.String(r.next(2 * int(n)))
		if err != nil {
			return "", false
		}
		proc = procIds[strings.TrimPrefix(strings.ToLower(name), "sys.")]
	default:
		return "", false
	}
	r.uint16() // option flags

	var position int
	switch proc {
	case procExecuteSql:
	case procPrepare, procPrepExec:
		position = 2
	default:
		return "", false
	}
	var statement string
	for i := 0; !r.bad && len(r.b) > 0; i++ {
		name, value, isText := r.anyParameter()
		switch {
		case i < position:
			// A named parameter may be bound to any position.
			if name != "" {
				return "", false
			}
		case i == position:
			if !isText || (name != "" && !strings.EqualFold(name, "@stmt")) {
				return "", false
			}
			s, err := tds.String(value)
			if err != nil || !bytes.Equal(tds.UCS2(s), value) {
				return "", false
			}
			statement = s
		default:
			if strings.EqualFold(name, "@stmt") || strings.EqualFold(name, "@statement") {
				return "", false
			}
		}
	}
	return statement, !r.bad && statement != ""
}

// anyParameter reads one parameter of any of the common types. isText reports a
// value of a Unicode text type. bad is set for anything else.
func (r *reader) anyParameter() (name string, value []byte, isText bool) {
	const (
		byReference = 0x01
		collation   = 5
	)
	n := int(r.byte())
	if n > maxParameterName {
		r.bad = true
		return "", nil, false
	}
	name, err := tds.String(r.next(2 * n))
	if err != nil {
		r.bad = true
	}
	// An encrypted value or a request for the default value is refused.
	if r.byte()&^byte(byReference) != 0 {
		r.bad = true
	}
	// short reads a value with a two byte length, or in parts.
	short := func(maxLen uint16) []byte {
		if maxLen == 0xffff {
			return r.chunks()
		}
		if l := r.uint16(); l != 0xffff {
			return r.next(int(l))
		}
		return nil
	}
	switch t := r.byte(); t {
	case 0x1f: // null
	case 0x30, 0x32: // tinyint, bit
		r.next(1)
	case 0x34: // smallint
		r.next(2)
	case 0x38, 0x3a, 0x3b, 0x7a: // int, smalldatetime, real, smallmoney
		r.next(4)
	case 0x3c, 0x3d, 0x3e, 0x7f: // money, datetime, float, bigint
		r.next(8)
	case 0x24, 0x26, 0x68, 0x6d, 0x6e, 0x6f: // guid and nullable fixed types
		r.byte()
		r.next(int(r.byte()))
	case 0x6a, 0x6c: // decimal, numeric
		r.next(3)
		r.next(int(r.byte()))
	case 0x28: // date
		r.next(int(r.byte()))
	case 0x29, 0x2a, 0x2b: // time, datetime2, datetimeoffset
		r.byte()
		r.next(int(r.byte()))
	case 0xe7, 0xef: // nvarchar, nchar
		maxLen := r.uint16()
		r.next(collation)
		return name, short(maxLen), true
	case 0xa7, 0xaf: // varchar, char
		maxLen := r.uint16()
		r.next(collation)
		short(maxLen)
	case 0xa5, 0xad: // varbinary, binary
		short(r.uint16())
	case 0x63, 0x23, 0x22: // ntext, text, image
		r.uint32()
		if t != 0x22 {
			r.next(collation)
		}
		if l := r.uint32(); l != 0xffffffff {
			value = r.next(int(l))
		}
		return name, value, t == 0x63
	case 0xf1: // xml
		if r.byte() != 0 {
			r.next(2 * int(r.byte()))
			r.next(2 * int(r.byte()))
			r.next(2 * int(r.uint16()))
		}
		r.chunks()
	default:
		r.bad = true
	}
	return name, nil, false
}
