// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"encoding/binary"
	"strings"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mssql/tds"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
)

// command is what a client message asks for, as far as its audit record needs.
type command struct {
	kind      string
	statement string
	// verb replaces the verb read from the statement when it is set.
	verb string
}

// parseCommand reads a client message. A message that is not allowed or cannot
// be parsed is refused.
func parseCommand(m *tds.Message) (command, error) {
	const resetBits = tds.StatusResetConnection | tds.StatusResetKeepTransaton
	if m.Status&^resetBits != 0 {
		return command{}, ErrRefused
	}
	switch m.Type {
	case tds.TypeSQLBatch, tds.TypeRPC, tds.TypeTransManager:
	default:
		return command{}, ErrRefused
	}
	// Each of these starts with its headers and their total length.
	if len(m.Payload) < 4 {
		return command{}, ErrRefused
	}
	n := int64(binary.LittleEndian.Uint32(m.Payload))
	if n < 4 || n > int64(len(m.Payload)) {
		return command{}, ErrRefused
	}
	body := m.Payload[n:]
	switch m.Type {
	case tds.TypeSQLBatch:
		s, err := tds.String(body)
		if err != nil || s == "" {
			return command{}, ErrRefused
		}
		return command{kind: queryaudit.CommandQuery, statement: s}, nil
	case tds.TypeTransManager:
		return parseTransaction(body)
	}
	return parseRPC(body)
}

// parseTransaction allows local transactions. Distributed ones are refused.
func parseTransaction(b []byte) (command, error) {
	if len(b) < 2 {
		return command{}, ErrRefused
	}
	verb, ok := map[uint16]string{5: "begin", 7: "commit", 8: "rollback", 9: "savepoint"}[binary.LittleEndian.Uint16(b)]
	if !ok {
		return command{}, ErrRefused
	}
	return command{kind: queryaudit.CommandQuery, verb: verb}, nil
}

// Stored procedures that carry a statement.
const (
	procExecuteSql = 10
	procPrepare    = 11
	procPrepExec   = 13
)

var procIds = map[string]uint16{"sp_executesql": procExecuteSql, "sp_prepare": procPrepare, "sp_prepexec": procPrepExec}

// parseRPC reads the first call of an RPC message.
func parseRPC(b []byte) (command, error) {
	r := &reader{b: b}
	var proc uint16
	switch n := r.uint16(); {
	case n == 0xffff:
		proc = r.uint16()
	case n > 0 && n <= 776:
		name, err := tds.String(r.next(2 * int(n)))
		if err != nil {
			return command{}, ErrRefused
		}
		name = strings.ToLower(name[strings.LastIndex(name, ".")+1:])
		proc = procIds[strings.Trim(name, `[]" `)]
	default:
		return command{}, ErrRefused
	}
	r.uint16() // option flags
	if r.bad {
		return command{}, ErrRefused
	}
	// The statement is the parameter at this position.
	position, kind := 0, queryaudit.CommandQuery
	switch proc {
	case procExecuteSql:
	case procPrepare:
		position, kind = 2, queryaudit.CommandPrepare
	case procPrepExec:
		position, kind = 2, queryaudit.CommandExecute
	default:
		return command{kind: queryaudit.CommandExecute, verb: "execute"}, nil
	}
	for i := 0; ; i++ {
		text, isText := r.parameter()
		switch {
		case r.bad:
			return command{}, ErrRefused
		case i < position:
		case !isText || text == "":
			return command{}, ErrRefused
		default:
			return command{kind: kind, statement: text}, nil
		}
	}
}

// reader reads an RPC message. bad is set, and stays set, once something does
// not fit or is not understood.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) next(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if v := r.next(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) uint16() uint16 {
	if v := r.next(2); v != nil {
		return binary.LittleEndian.Uint16(v)
	}
	return 0
}

func (r *reader) uint32() uint32 {
	if v := r.next(4); v != nil {
		return binary.LittleEndian.Uint32(v)
	}
	return 0
}

// parameter reads one parameter of the types that can stand before or be a
// statement, and returns its text when it is text.
func (r *reader) parameter() (string, bool) {
	const (
		typeInt4     = 0x38
		typeIntN     = 0x26
		typeNText    = 0x63
		typeNVarChar = 0xe7
		typeNChar    = 0xef

		encrypted = 0x08
		collation = 5
	)
	r.next(2 * int(r.byte())) // name
	if r.byte()&encrypted != 0 {
		r.bad = true
	}
	var value []byte
	switch r.byte() {
	case typeInt4:
		r.next(4)
		return "", false
	case typeIntN:
		r.byte()
		r.next(int(r.byte()))
		return "", false
	case typeNVarChar, typeNChar:
		max := r.uint16()
		r.next(collation)
		if max == 0xffff {
			value = r.chunks()
		} else if n := r.uint16(); n != 0xffff {
			value = r.next(int(n))
		}
	case typeNText:
		r.uint32()
		r.next(collation)
		if n := r.uint32(); n != 0xffffffff {
			value = r.next(int(n))
		}
	default:
		r.bad = true
	}
	s, err := tds.String(value)
	if err != nil {
		r.bad = true
	}
	return s, true
}

// chunks reads a value sent in parts.
func (r *reader) chunks() []byte {
	total := r.next(8)
	if total == nil || binary.LittleEndian.Uint64(total) == ^uint64(0) {
		return nil
	}
	var value []byte
	for {
		n := r.uint32()
		if r.bad || n == 0 {
			return value
		}
		value = append(value, r.next(int(n))...)
	}
}
