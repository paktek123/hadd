// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"encoding/binary"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/mssql/tds"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func le16(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func cat(parts ...[]byte) (b []byte) {
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func rpcById(id uint16, params ...[]byte) []byte {
	return cat(headers(), le16(0xffff), le16(id), le16(0), cat(params...))
}

func intParam() []byte { return []byte{0, 1, 0x26, 4, 4, 1, 0, 0, 0} }

func textParam(s string) []byte {
	v := tds.UCS2(s)
	return cat([]byte{0, 0, 0xe7}, le16(8000), make([]byte, 5), le16(uint16(len(v))), v)
}

func longTextParam(s string) []byte {
	v := tds.UCS2(s)
	return cat([]byte{0, 0, 0xe7}, le16(0xffff), make([]byte, 5), le32(uint32(len(v))), le32(0), le32(uint32(len(v))), v, le32(0))
}

func TestParseCommand(t *testing.T) {
	named := func(name string, params ...[]byte) []byte {
		return cat(headers(), le16(uint16(len(name))), tds.UCS2(name), le16(0), cat(params...))
	}
	for name, tc := range map[string]struct {
		typ     byte
		payload []byte
		want    command
	}{
		"executesql":      {tds.TypeRPC, rpcById(10, textParam("select 1")), command{kind: queryaudit.CommandQuery, statement: "select 1"}},
		"long statement":  {tds.TypeRPC, rpcById(10, longTextParam("update t")), command{kind: queryaudit.CommandQuery, statement: "update t"}},
		"by name":         {tds.TypeRPC, named("sys.sp_executesql", textParam("select 1")), command{kind: queryaudit.CommandQuery, statement: "select 1"}},
		"prepare":         {tds.TypeRPC, rpcById(11, intParam(), textParam("@a int"), textParam("select @a")), command{kind: queryaudit.CommandPrepare, statement: "select @a"}},
		"prepexec":        {tds.TypeRPC, rpcById(13, intParam(), textParam(""), textParam("delete t")), command{kind: queryaudit.CommandExecute, statement: "delete t"}},
		"execute":         {tds.TypeRPC, rpcById(12, intParam()), command{kind: queryaudit.CommandExecute, verb: "execute"}},
		"other procedure": {tds.TypeRPC, named("report", intParam()), command{kind: queryaudit.CommandExecute, verb: "execute"}},
		"commit":          {tds.TypeTransManager, cat(headers(), le16(7)), command{kind: queryaudit.CommandQuery, verb: "commit"}},
	} {
		got, err := parseCommand(&tds.Message{Type: tc.typ, Payload: tc.payload})
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}
	whole := rpcById(10, longTextParam("select 1"))
	for name, payload := range map[string][]byte{
		"no statement":   rpcById(10),
		"not text":       rpcById(10, intParam()),
		"unknown type":   rpcById(10, []byte{0, 0, 0x6c}),
		"encrypted":      rpcById(10, []byte{0, 8, 0x26, 4, 0}),
		"truncated":      whole[:len(whole)-7],
		"no procedure":   cat(headers(), le16(0), le16(0)),
		"long name":      cat(headers(), le16(900)),
		"only the flags": cat(headers(), le16(0xffff)),
	} {
		_, err := parseCommand(&tds.Message{Type: tds.TypeRPC, Payload: payload})
		assert.ErrorIs(t, err, ErrRefused, name)
	}
}
