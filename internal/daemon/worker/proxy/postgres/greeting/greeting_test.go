// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package greeting

import (
	"bytes"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWrite(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	require.NoError(t, Write(&buf, Ready{
		Parameters: map[string]string{"server_version": "17.1", "session_authorization": "CANARYUSER", "TimeZone": "UTC"},
		ProcessID:  7, SecretKey: 9, TxStatus: 'I',
	}))
	assert.NotContains(t, buf.String(), "CANARYUSER")

	fe := pgproto3.NewFrontend(&buf, nil)
	var got []any
	for range 5 {
		m, err := fe.Receive()
		require.NoError(t, err)
		switch v := m.(type) {
		case *pgproto3.AuthenticationOk:
			got = append(got, "ok")
		case *pgproto3.ParameterStatus:
			got = append(got, v.Name+"="+v.Value)
		case *pgproto3.BackendKeyData:
			assert.Equal(t, uint32(7), v.ProcessID)
			assert.Equal(t, []byte{0, 0, 0, 9}, v.SecretKey)
			got = append(got, "key")
		case *pgproto3.ReadyForQuery:
			got = append(got, "ready")
		}
	}
	assert.Equal(t, []any{"ok", "TimeZone=UTC", "server_version=17.1", "key", "ready"}, got)

	assert.ErrorIs(t, Write(&buf, Ready{TxStatus: 'X'}), ErrRefused)
	assert.ErrorIs(t, Write(&buf, Ready{TxStatus: 'I', Parameters: map[string]string{"TimeZone": "a\x00b"}}), ErrRefused)
}
