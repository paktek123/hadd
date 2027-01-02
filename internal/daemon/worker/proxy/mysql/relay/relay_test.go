// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pkt(seq byte, payload ...byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, payload...)
}

func cmd(c byte, rest string) []byte { return pkt(0, append([]byte{c}, rest...)...) }

type side struct {
	io.Reader
	out bytes.Buffer
}

func (s *side) Write(p []byte) (int, error) { return s.out.Write(p) }

func eofPacket(seq byte, status uint16) []byte {
	return pkt(seq, 0xfe, 0, 0, byte(status), byte(status>>8))
}

func ok(seq byte) []byte { return pkt(seq, 0, 0, 0, 2, 0, 0, 0) }

func errPacket(code uint16) []byte {
	return pkt(1, append(binary.LittleEndian.AppendUint16([]byte{0xff}, code), "#42S02CANARY"...)...)
}

func join(p ...[]byte) []byte { return bytes.Join(p, nil) }

// failResults makes run use a sink that refuses only result records.
type sinkState int

const (
	sinkUp sinkState = iota
	sinkDown
	sinkRefusesResults
)

func run(t *testing.T, client, server []byte, state sinkState) (*side, []string, error) {
	t.Helper()
	var got []string
	fail, failResults := state == sinkDown, state == sinkRefusesResults
	c := &side{Reader: bytes.NewReader(client)}
	s := &session{
		cfg: Config{SessionId: "s_1", ConnectionId: "sc_1", Audit: func(_ context.Context, r queryaudit.Record) error {
			if fail {
				return errors.New("sink is down")
			}
			if r.Outcome == queryaudit.OutcomeSent {
				return nil
			}
			if failResults {
				return errors.New("sink is down")
			}
			got = append(got, r.Command+" "+r.Verb+" "+r.Outcome+" "+r.ErrorCode)
			return nil
		}},
		client: c, server: &side{Reader: bytes.NewReader(server)}, statements: map[uint32]queryaudit.Record{},
	}
	err := s.run(context.Background())
	return c, got, err
}

func TestRun(t *testing.T) {
	t.Parallel()
	resultSet := join(pkt(1, 1), pkt(2, 3, 'd', 'e', 'f'), eofPacket(3, 0), pkt(4, 1, 'x'))
	client := join(
		cmd(0x03, "select 'CANARY'"),
		cmd(0x03, "drop table missing"),
		cmd(0x16, "delete from t where a=?"),
		cmd(0x17, "\x07\x00\x00\x00\x00"),
		cmd(0x19, "\x07\x00\x00\x00"),
		cmd(0x17, "\x07\x00\x00\x00\x00"),
		cmd(0x03, "call p()"),
		cmd(0x0e, ""),
		cmd(0x01, ""),
	)
	server := join(
		resultSet, eofPacket(5, 0),
		errPacket(1051),
		pkt(1, 0, 7, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0), pkt(2, 3, 'd', 'e', 'f'), eofPacket(3, 0),
		ok(1),
		errPacket(1243),
		// Two results, the second one failing part way through its rows.
		resultSet, eofPacket(5, statusMoreResults), resultSet, errPacket(3024),
		ok(1),
	)
	c, got, err := run(t, client, server, sinkUp)
	require.NoError(t, err)
	assert.Equal(t, server, c.out.Bytes(), "responses are passed on unchanged")
	assert.Equal(t, []string{
		"query select ok ",
		"query drop error 1051",
		"prepare delete ok ",
		"execute delete ok ",
		"execute other error 1243",
		"query call error 3024",
	}, got)
}

// A connection opened while records cannot be written must not run anything.
func TestRun_NothingRunsUnrecorded(t *testing.T) {
	t.Parallel()
	for name, command := range map[string][]byte{
		"query":   cmd(0x03, "delete from t"),
		"prepare": cmd(0x16, "delete from t"),
		"execute": cmd(0x17, "\x07\x00\x00\x00\x00"),
	} {
		server := &side{Reader: bytes.NewReader(nil)}
		s := &session{
			cfg: Config{SessionId: "s_1", ConnectionId: "sc_1", Audit: func(context.Context, queryaudit.Record) error {
				return errors.New("sink is down")
			}},
			client: &side{Reader: bytes.NewReader(command)}, server: server, statements: map[uint32]queryaudit.Record{},
		}
		assert.ErrorIs(t, s.run(context.Background()), ErrAudit, name)
		assert.Empty(t, server.out.Bytes(), "the server received the %s", name)
	}
}

func TestRun_FailsClosed(t *testing.T) {
	t.Parallel()
	c, _, err := run(t, cmd(0x03, "select 1"), ok(1), sinkRefusesResults)
	assert.ErrorIs(t, err, ErrAudit)
	assert.Empty(t, c.out.Bytes(), "no answer without a record")

	_, got, err := run(t, cmd(0x03, "select 1"), pkt(1, 1), sinkUp)
	assert.Error(t, err)
	assert.Equal(t, []string{"query select error 2013"}, got)

	c, got, err = run(t, cmd(0x03, "load data local infile 'x' into table t"), pkt(1, 0xfb, '/', 'x'), sinkUp)
	assert.ErrorIs(t, err, ErrRefused)
	assert.Empty(t, c.out.Bytes())
	assert.Len(t, got, 1)

	_, _, err = run(t, cmd(0x11, "root"), nil, sinkUp)
	assert.Error(t, err, "change user")
	_, _, err = run(t, pkt(1, 0x0e), nil, sinkUp)
	assert.ErrorIs(t, err, ErrRefused)

	assert.ErrorIs(t, Serve(context.Background(), nil, Config{}), ErrRefused)
}

// A blocked statement is answered with an error, is not sent and ends the
// connection.
func TestRun_Guardrails(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ command, inspected string }{
		"query":                {string(cmd(0x03, "drop table CANARY")), "drop table CANARY"},
		"prepare":              {string(cmd(0x16, "drop table CANARY")), "drop table CANARY"},
		"execute not prepared": {string(cmd(0x17, "\x07\x00\x00\x00\x00")), ""},
	} {
		var inspected string
		var records, uninspected int
		client := &side{Reader: bytes.NewReader([]byte(tc.command))}
		server := &side{Reader: bytes.NewReader(nil)}
		s := &session{
			cfg: Config{
				SessionId: "s_1", ConnectionId: "sc_1",
				Audit: func(context.Context, queryaudit.Record) error { records++; return nil },
				Check: func(_ context.Context, statement []byte, _ bool) (string, bool) {
					inspected = string(statement)
					return "Do not drop.", true
				},
				Uninspected: func(context.Context) { uninspected++ },
			},
			client: client, server: server, statements: map[uint32]queryaudit.Record{},
		}
		assert.ErrorIs(t, s.run(context.Background()), ErrBlocked, name)
		assert.Equal(t, tc.inspected, inspected, name)
		assert.Equal(t, tc.inspected == "", uninspected == 1, name)
		assert.Empty(t, server.out.Bytes(), "the server received the %s", name)
		assert.Zero(t, records, "%s is not recorded as sent", name)
		reply := client.out.String()
		require.Greater(t, len(reply), 13, name)
		assert.Equal(t, "\x01\xff\xcb\x04#42000", reply[3:13], name)
		assert.NotContains(t, reply, "CANARY")
	}
}

// A prepared statement is marked as one, so that one approval never covers
// many executions.
func TestRun_GuardrailsPreparedFlag(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		command  byte
		prepared bool
	}{
		"query":   {0x03, false},
		"prepare": {0x16, true},
	} {
		var got []bool
		s := &session{
			cfg: Config{
				SessionId: "s_1", ConnectionId: "sc_1",
				Audit: func(context.Context, queryaudit.Record) error { return nil },
				Check: func(_ context.Context, _ []byte, prepared bool) (string, bool) {
					got = append(got, prepared)
					return "Do not drop.", true
				},
				Uninspected: func(context.Context) {},
			},
			client: &side{Reader: bytes.NewReader(cmd(tc.command, "drop table t"))},
			server: &side{Reader: bytes.NewReader(nil)}, statements: map[uint32]queryaudit.Record{},
		}
		assert.ErrorIs(t, s.run(context.Background()), ErrBlocked, name)
		assert.Equal(t, []bool{tc.prepared}, got, name)
	}
}
