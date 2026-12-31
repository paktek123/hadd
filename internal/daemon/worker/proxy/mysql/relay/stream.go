// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mysql/commands"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
)

const (
	// maxStatement bounds the text of a query or prepare command.
	maxStatement = 1 << 20
	// maxFullPacket is the payload length of a packet that is continued.
	maxFullPacket = 1<<24 - 1
	maxStatements = 10_000
	// peekBytes is enough of a server packet to follow a response.
	peekBytes = 32

	statusMoreResults  = 0x0008
	statusCursorExists = 0x0040

	// codeLost is recorded when a response never completed: the server
	// connection was lost.
	codeLost = "2013"
)

type session struct {
	cfg        Config
	client     io.ReadWriter
	server     io.ReadWriter
	statements map[uint32]queryaudit.Record
}

// run passes commands on one at a time and returns when the client quits.
func (s *session) run(ctx context.Context) error {
	for {
		head, payload, err := readCommand(s.client)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		name, err := commands.Check(payload)
		if err != nil {
			return err
		}
		if s.cfg.Mask != nil && !maskedCommand(name) {
			return fmt.Errorf("%w: command is not supported on a masked target", ErrRefused)
		}
		var record *queryaudit.Record
		switch name {
		case "query", "prepare":
			if len(payload) > maxStatement {
				return fmt.Errorf("%w: statement is too large to audit", ErrRefused)
			}
			if err := s.inspect(ctx, payload[1:]); err != nil {
				return err
			}
			command := queryaudit.CommandQuery
			if name == "prepare" {
				command = queryaudit.CommandPrepare
			}
			r, err := s.record(command, string(payload[1:]))
			if err != nil {
				return err
			}
			record = &r
		case "execute":
			if len(payload) < 5 {
				return fmt.Errorf("%w: malformed command", ErrRefused)
			}
			r, ok := s.statements[binary.LittleEndian.Uint32(payload[1:])]
			if !ok && s.cfg.Check != nil {
				return s.refuse("the prepared statement was not inspected")
			}
			if !ok {
				if r, err = s.record(queryaudit.CommandExecute, ""); err != nil {
					return err
				}
			}
			r.Command = queryaudit.CommandExecute
			record = &r
		case "close":
			if len(payload) >= 5 {
				delete(s.statements, binary.LittleEndian.Uint32(payload[1:]))
			}
		case "reset_connection":
			clear(s.statements)
		}

		// Nothing may run while records cannot be written, so a record exists
		// before the statement reaches the server.
		if record != nil {
			sent := *record
			sent.Outcome = queryaudit.OutcomeSent
			if err := s.write(ctx, &sent, ""); err != nil {
				return err
			}
		}
		if _, err := s.server.Write(append(head, payload...)); err != nil {
			return s.lost(ctx, record, err)
		}
		switch name {
		case "quit":
			return nil
		case "close", "send_long_data":
			continue // no response
		}
		if err := s.response(ctx, name, record); err != nil {
			return err
		}
	}
}

func (s *session) record(command, statement string) (queryaudit.Record, error) {
	r, err := queryaudit.New(s.cfg.SessionId, s.cfg.ConnectionId, queryaudit.MySQL, command, statement, "")
	if err != nil {
		return r, ErrAudit
	}
	return r, nil
}

// write sends the record, if the command has one.
func (s *session) write(ctx context.Context, record *queryaudit.Record, code string) error {
	if record == nil {
		return nil
	}
	r := *record
	if code != "" {
		r.Outcome, r.ErrorCode = queryaudit.OutcomeError, code
	}
	// The record must be written even when ctx ended the connection.
	if err := s.cfg.Audit(context.WithoutCancel(ctx), r); err != nil {
		return ErrAudit
	}
	return nil
}

// lost records a command that was sent but not answered, as it may have run.
func (s *session) lost(ctx context.Context, record *queryaudit.Record, cause error) error {
	if err := s.write(ctx, record, codeLost); err != nil {
		return err
	}
	return cause
}

func readCommand(r io.Reader) (head, payload []byte, err error) {
	head = make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, nil, err
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if n == 0 || n == maxFullPacket || head[3] != 0 {
		return nil, nil, fmt.Errorf("%w: command packet is not supported", ErrRefused)
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, nil, err
	}
	return head, payload, nil
}

// packet is the start of one server packet. rest is still to be read.
type packet struct {
	head      [4]byte
	peek      []byte
	length    int
	rest      int
	continued bool // it continues the packet before it
}

// eof reports whether the packet ends a list, and the server status with it.
func (p packet) eof() (uint16, bool) {
	if p.continued || p.length >= 9 || p.length < 5 || p.peek[0] != 0xfe {
		return 0, false
	}
	return binary.LittleEndian.Uint16(p.peek[3:]), true
}

func (p packet) failed() (string, bool) {
	if p.continued || p.length < 3 || p.peek[0] != 0xff {
		return "", false
	}
	return strconv.Itoa(int(binary.LittleEndian.Uint16(p.peek[1:]))), true
}

// okStatus returns the server status of an OK packet.
func okStatus(p []byte) (uint16, bool) {
	p = p[1:]
	for range 2 { // affected rows, last insert id
		if len(p) == 0 {
			return 0, false
		}
		size := 1
		switch p[0] {
		case 0xfc:
			size = 3
		case 0xfd:
			size = 4
		case 0xfe:
			size = 9
		}
		if len(p) < size {
			return 0, false
		}
		p = p[size:]
	}
	if len(p) < 2 {
		return 0, false
	}
	return binary.LittleEndian.Uint16(p), true
}

type state int

const (
	first   state = iota // the first packet of a result
	columns              // column definitions up to EOF
	rows                 // rows up to EOF
)

// response forwards the server's answer to one command. The audit record is
// written before the last packet reaches the client.
func (s *session) response(ctx context.Context, command string, record *queryaudit.Record) error {
	var (
		st        = first
		lists     int // EOF packets left in a prepare response
		prepared  uint32
		continued bool
	)
	switch command {
	case "field_list":
		st = columns
	case "fetch":
		st = rows
	}
	for {
		p := packet{continued: continued}
		if _, err := io.ReadFull(s.server, p.head[:]); err != nil {
			return s.lost(ctx, record, err)
		}
		p.length = int(p.head[0]) | int(p.head[1])<<8 | int(p.head[2])<<16
		p.peek = make([]byte, min(p.length, peekBytes))
		p.rest = p.length - len(p.peek)
		if _, err := io.ReadFull(s.server, p.peek); err != nil {
			return s.lost(ctx, record, err)
		}
		continued = p.length == maxFullPacket

		done, code, at := false, "", st
		malformed := func() error {
			return s.lost(ctx, record, fmt.Errorf("%w: malformed response", ErrRefused))
		}
		switch {
		case p.continued:
		case command == "statistics":
			done = true
		default:
			if c, ok := p.failed(); ok {
				done, code = true, c
				break
			}
			if len(p.peek) == 0 {
				return malformed()
			}
			status, isEOF := p.eof()
			switch {
			case command == "prepare" && st == first:
				if p.peek[0] != 0x00 || len(p.peek) < 9 {
					return malformed()
				}
				prepared = binary.LittleEndian.Uint32(p.peek[1:])
				for _, n := range []uint16{binary.LittleEndian.Uint16(p.peek[5:]), binary.LittleEndian.Uint16(p.peek[7:])} {
					if n > 0 {
						lists++
					}
				}
				st, done = columns, lists == 0
			case command == "prepare":
				if isEOF {
					lists--
					done = lists == 0
				}
			case st == first && commands.IsLocalInfileRequest(p.peek):
				return s.lost(ctx, record, fmt.Errorf("%w: the server asked for a client file", ErrRefused))
			case st == first && p.peek[0] == 0x00:
				status, ok := okStatus(p.peek)
				if !ok {
					return malformed()
				}
				done = status&statusMoreResults == 0
			case st == first && isEOF:
				done = true // answer of set_option
			case st == first:
				st = columns
			case st == columns && isEOF:
				st = rows
				done = command == "field_list" || status&statusCursorExists != 0
			case st == rows && isEOF:
				if status&statusMoreResults != 0 {
					st = first
				} else {
					done = true
				}
			}
		}

		if s.cfg.Mask != nil {
			if err := s.mask(&p, command, at == first, at == rows); err != nil {
				return s.lost(ctx, record, err)
			}
			if done {
				if err := s.cfg.Mask.Flush(); err != nil {
					return s.lost(ctx, record, err)
				}
			}
		}

		if done {
			if command == "prepare" && code == "" {
				if len(s.statements) >= maxStatements {
					return s.lost(ctx, record, fmt.Errorf("%w: too many prepared statements", ErrRefused))
				}
				s.statements[prepared] = *record
			}
			if err := s.write(ctx, record, code); err != nil {
				return err
			}
		}
		fail := func(err error) error {
			if done {
				return err
			}
			return s.lost(ctx, record, err)
		}
		if _, err := s.client.Write(append(p.head[:], p.peek...)); err != nil {
			return fail(err)
		}
		if p.rest > 0 {
			if _, err := io.CopyN(s.client, s.server, int64(p.rest)); err != nil {
				return fail(err)
			}
		}
		if done {
			return nil
		}
	}
}
