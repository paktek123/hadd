// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package greeting tells a PostgreSQL client that its session is ready, once
// the proxy has logged in to the server. The client is not asked for a
// password. Nothing calls it yet.
package greeting

import (
	"encoding/binary"
	"errors"
	"io"

	"github.com/jackc/pgx/v5/pgproto3"
)

// forwarded are the server parameters a client may see. Others, such as
// session_authorization, which names the injected user, are left out.
var forwarded = []string{
	"DateStyle", "IntervalStyle", "TimeZone", "application_name",
	"client_encoding", "integer_datetimes", "server_encoding",
	"server_version", "standard_conforming_strings",
}

// ErrRefused means the greeting could not be built from the given values.
var ErrRefused = errors.New("postgres greeting refused")

// Ready is the state of the server connection to report.
type Ready struct {
	// Parameters are the ParameterStatus values the server sent.
	Parameters map[string]string
	// ProcessID and SecretKey are the cancel key the proxy made for this
	// client, never the server's.
	ProcessID uint32
	SecretKey uint32
	// TxStatus is 'I', 'T' or 'E'.
	TxStatus byte
}

// Write sends AuthenticationOk, the parameters, the cancel key and
// ReadyForQuery in one write.
func Write(w io.Writer, r Ready) error {
	switch r.TxStatus {
	case 'I', 'T', 'E':
	default:
		return ErrRefused
	}
	msgs := []pgproto3.BackendMessage{&pgproto3.AuthenticationOk{}}
	for _, name := range forwarded {
		value, ok := r.Parameters[name]
		if !ok {
			continue
		}
		for i := 0; i < len(value); i++ {
			if value[i] == 0 {
				return ErrRefused
			}
		}
		msgs = append(msgs, &pgproto3.ParameterStatus{Name: name, Value: value})
	}
	msgs = append(msgs,
		&pgproto3.BackendKeyData{ProcessID: r.ProcessID, SecretKey: binary.BigEndian.AppendUint32(nil, r.SecretKey)},
		&pgproto3.ReadyForQuery{TxStatus: r.TxStatus},
	)
	var out []byte
	for _, m := range msgs {
		var err error
		if out, err = m.Encode(out); err != nil {
			return ErrRefused
		}
	}
	_, err := w.Write(out)
	return err
}
