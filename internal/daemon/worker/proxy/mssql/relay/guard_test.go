// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mssql/tds"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func guardMessage(typ byte, body []byte) *tds.Message {
	headers := binary.LittleEndian.AppendUint32(nil, 4)
	return &tds.Message{Type: typ, Payload: append(headers, body...)}
}

func nvarchar(name, value string) []byte {
	b := append([]byte{byte(len(name))}, tds.UCS2(name)...)
	b = append(b, 0, 0xe7)
	b = binary.LittleEndian.AppendUint16(b, 8000)
	b = append(b, 0, 0, 0, 0, 0)
	v := tds.UCS2(value)
	return append(binary.LittleEndian.AppendUint16(b, uint16(len(v))), v...)
}

func outputInt(name string) []byte {
	b := append([]byte{byte(len(name))}, tds.UCS2(name)...)
	return append(b, 1, 0x26, 4, 0) // an output int that is null
}

func callById(proc uint16, params ...[]byte) []byte {
	b := []byte{0xff, 0xff}
	b = binary.LittleEndian.AppendUint16(b, proc)
	b = append(b, 0, 0)
	for _, p := range params {
		b = append(b, p...)
	}
	return b
}

func rpcByName(name string, params ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, uint16(len(name)))
	b = append(append(b, tds.UCS2(name)...), 0, 0)
	for _, p := range params {
		b = append(b, p...)
	}
	return b
}

func TestInspectable(t *testing.T) {
	stmt := nvarchar("", "drop table t")
	cases := []struct {
		name string
		m    *tds.Message
		want string
		ok   bool
	}{
		{"batch", guardMessage(tds.TypeSQLBatch, tds.UCS2("select 1")), "select 1", true},
		{"unpaired surrogate", guardMessage(tds.TypeSQLBatch, []byte{0x00, 0xd8}), "", false},
		{"transaction", guardMessage(tds.TypeTransManager, []byte{7, 0}), "", true},
		{"bulk load", guardMessage(tds.TypeBulkLoad, []byte{0}), "", false},
		{"executesql by id", guardMessage(tds.TypeRPC, callById(procExecuteSql, stmt, nvarchar("@p", "x"))), "drop table t", true},
		{"executesql by name", guardMessage(tds.TypeRPC, rpcByName("sys.sp_executesql", nvarchar("@stmt", "drop table t"))), "drop table t", true},
		{"prepexec", guardMessage(tds.TypeRPC, callById(procPrepExec, outputInt(""), nvarchar("", ""), stmt, outputInt(""))), "drop table t", true},
		{"prepare", guardMessage(tds.TypeRPC, callById(procPrepare, outputInt(""), nvarchar("", ""), stmt)), "drop table t", true},
		{"execute of a handle", guardMessage(tds.TypeRPC, callById(12, outputInt(""))), "", false},
		{"cursor", guardMessage(tds.TypeRPC, callById(2, outputInt(""), stmt)), "", false},
		{"other procedure", guardMessage(tds.TypeRPC, rpcByName("dbo.sp_executesql", stmt)), "", false},
		{"bracketed name", guardMessage(tds.TypeRPC, rpcByName("[x.sp_executesql]", stmt)), "", false},
		{"second call 7.2", guardMessage(tds.TypeRPC, append(callById(procExecuteSql, stmt), append([]byte{0xff}, callById(procExecuteSql, stmt)...)...)), "", false},
		{"second call 7.0", guardMessage(tds.TypeRPC, append(callById(procExecuteSql, stmt), append([]byte{0x80}, callById(procExecuteSql, stmt)...)...)), "", false},
		{"named statement elsewhere", guardMessage(tds.TypeRPC, callById(procExecuteSql, nvarchar("@other", "select 1"), nvarchar("@stmt", "drop table t"))), "", false},
		{"second statement", guardMessage(tds.TypeRPC, callById(procExecuteSql, stmt, nvarchar("@stmt", "select 1"))), "", false},
		{"named before prepare statement", guardMessage(tds.TypeRPC, callById(procPrepare, nvarchar("@stmt", "drop"), nvarchar("", ""), stmt)), "", false},
		{"unknown type", guardMessage(tds.TypeRPC, callById(procExecuteSql, stmt, []byte{0, 0, 0xf0, 0})), "", false},
		{"short parameter", guardMessage(tds.TypeRPC, callById(procExecuteSql, stmt, []byte{0, 0, 0x38, 1})), "", false},
		{"no statement", guardMessage(tds.TypeRPC, callById(procExecuteSql)), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := inspectable(tc.m)
			assert.Equal(t, tc.ok, ok)
			if tc.ok {
				assert.Equal(t, tc.want, got)
			}
		})
	}
}

func TestInspect(t *testing.T) {
	var seen []string
	uninspected := 0
	cfg := Config{
		Check: func(_ context.Context, statement []byte) (string, bool) {
			seen = append(seen, string(statement))
			return "no drops", strings.Contains(string(statement), "drop")
		},
		Uninspected: func(context.Context) { uninspected++ },
	}
	run := func(m *tds.Message) (*tds.Message, error) {
		client, peer := net.Pipe()
		defer peer.Close()
		read := make(chan *tds.Message, 1)
		go func() {
			r, _ := tds.ReadMessage(peer, maxLogin)
			read <- r
			_, _ = io.Copy(io.Discard, peer)
		}()
		err := inspect(context.Background(), cfg, client, m, tds.DefaultPacketSize)
		_ = client.Close()
		return <-read, err
	}

	answer, err := run(guardMessage(tds.TypeSQLBatch, tds.UCS2("select 1")))
	assert.NoError(t, err)
	assert.Nil(t, answer)

	answer, err = run(guardMessage(tds.TypeSQLBatch, tds.UCS2("drop table t")))
	assert.ErrorIs(t, err, ErrBlocked)
	assert.NotContains(t, err.Error(), "drop table")
	require.NotNil(t, answer)
	assert.Contains(t, string(answer.Payload), string(tds.UCS2("no drops")))
	assert.NotContains(t, string(answer.Payload), string(tds.UCS2("drop table")))

	answer, err = run(guardMessage(tds.TypeRPC, callById(12, outputInt(""))))
	assert.ErrorIs(t, err, ErrBlocked)
	require.NotNil(t, answer)
	assert.Equal(t, 1, uninspected)
	assert.Equal(t, []string{"select 1", "drop table t"}, seen)
}
