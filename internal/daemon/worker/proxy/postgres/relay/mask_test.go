// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeMasker struct{ fail bool }

func (f fakeMasker) Value(b []byte) ([]byte, error) {
	if f.fail {
		return nil, errors.New("down")
	}
	return bytes.ReplaceAll(b, []byte("SECRET"), []byte("[X]")), nil
}

func (f fakeMasker) Flush() error { return nil }

// masked runs one simple query against a server answering with answer, and
// returns the messages the client got and how the relay ended.
func masked(t *testing.T, m Masker, answer ...pgproto3.BackendMessage) (string, error) {
	t.Helper()
	fe, client, done := start(t, &records{}, func(msg pgproto3.FrontendMessage) []pgproto3.BackendMessage {
		return answer
	}, func(c *Config) { c.Mask = m })
	fe.Send(&pgproto3.Query{String: "select 1"})
	flushed := make(chan error, 1)
	go func() { flushed <- fe.Flush() }()
	var got bytes.Buffer
	for {
		msg, err := fe.Receive()
		if err != nil {
			break
		}
		b, err := json.Marshal(msg)
		require.NoError(t, err)
		got.Write(b)
		if _, ok := msg.(*pgproto3.ReadyForQuery); ok {
			break
		}
	}
	<-flushed
	_ = client.Close()
	return got.String(), <-done
}

func column(format int16) *pgproto3.RowDescription {
	return &pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("SECRET_name"), Format: format}}}
}

func TestServe_Masked(t *testing.T) {
	t.Parallel()
	got, _ := masked(t, fakeMasker{},
		&pgproto3.NoticeResponse{Severity: "NOTICE", Code: "00000", Message: "a SECRET", Detail: "SECRET", Where: "SECRET"},
		&pgproto3.ParameterStatus{Name: "application_name", Value: "SECRET"},
		&pgproto3.NotificationResponse{Channel: "SECRET", Payload: "SECRET"},
		column(0),
		&pgproto3.DataRow{Values: [][]byte{[]byte("the SECRET"), nil, {}}},
		&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")},
		&pgproto3.ErrorResponse{Severity: "ERROR", Code: "22P02", Message: "SECRET"},
		ready,
	)
	assert.NotContains(t, got, "SECRET")
	assert.NotContains(t, got, "534543524554") // hex, as binary values are printed
	assert.Contains(t, got, "the [X]")
	assert.Contains(t, got, "22P02")
}

// Nothing that can not be scanned reaches the client.
func TestServe_MaskedRefuses(t *testing.T) {
	t.Parallel()
	row := &pgproto3.DataRow{Values: [][]byte{[]byte("SECRET")}}
	for name, tt := range map[string]struct {
		m      Masker
		answer []pgproto3.BackendMessage
	}{
		"binary column":  {fakeMasker{}, []pgproto3.BackendMessage{column(1), row, ready}},
		"copy out":       {fakeMasker{}, []pgproto3.BackendMessage{&pgproto3.CopyOutResponse{}, &pgproto3.CopyData{Data: []byte("SECRET")}, ready}},
		"copy data":      {fakeMasker{}, []pgproto3.BackendMessage{&pgproto3.CopyData{Data: []byte("SECRET")}, ready}},
		"masking failed": {fakeMasker{fail: true}, []pgproto3.BackendMessage{row, ready}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := masked(t, tt.m, tt.answer...)
			assert.NotContains(t, got, "SECRET")
			assert.NotContains(t, got, "534543524554")
			assert.Error(t, err)
		})
	}
}

func TestCheckMaskedRequest(t *testing.T) {
	t.Parallel()
	body := func(m pgproto3.FrontendMessage) []byte {
		b, err := m.Encode(nil)
		require.NoError(t, err)
		return b[5:]
	}
	params := [][]byte{[]byte("a"), nil}
	assert.NoError(t, checkMaskedRequest('B', body(&pgproto3.Bind{PreparedStatement: "s", Parameters: params})))
	assert.NoError(t, checkMaskedRequest('B', body(&pgproto3.Bind{ParameterFormatCodes: []int16{1}, Parameters: params, ResultFormatCodes: []int16{0, 0}})))
	assert.NoError(t, checkMaskedRequest('E', body(&pgproto3.Execute{})))

	for _, formats := range [][]int16{{1}, {0, 1}} {
		err := checkMaskedRequest('B', body(&pgproto3.Bind{Parameters: params, ResultFormatCodes: formats}))
		assert.ErrorIs(t, err, errBinary)
	}
	assert.ErrorIs(t, checkMaskedRequest('B', body(&pgproto3.Bind{DestinationPortal: "c"})), errNamedPortal)
	assert.ErrorIs(t, checkMaskedRequest('E', body(&pgproto3.Execute{Portal: "c"})), errNamedPortal)
	whole := body(&pgproto3.Bind{Parameters: params})
	assert.Error(t, checkMaskedRequest('B', whole[:len(whole)-1]))
	assert.Error(t, checkMaskedRequest('B', append(whole, 0)))
}
