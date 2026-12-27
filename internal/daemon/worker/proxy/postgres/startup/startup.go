// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package startup reads the first messages of a PostgreSQL client on the
// client leg of a proxied session. It declines encryption requests (the leg
// runs inside the already encrypted session proxy), recognises a cancel
// request, and accepts a protocol 3.0 startup message with an allow-list of
// parameters. The client's user name is discarded, as the proxy logs in with
// its own credential. Nothing calls it yet.
package startup

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

// MaxMessageBytes bounds a startup message, as the PostgreSQL server does.
const MaxMessageBytes = 10000

const (
	codeProtocol30 = 3 << 16
	codeCancel     = 80877102
	codeSSL        = 80877103
	codeGSSEnc     = 80877104
)

var (
	// ErrRefused means the client asked for something the proxy does not allow.
	ErrRefused = errors.New("postgres startup refused")
	// ErrMalformed means the client did not follow the protocol.
	ErrMalformed = errors.New("postgres startup message is malformed")
)

var allowed = map[string]bool{
	"database": true, "application_name": true, "client_encoding": true,
	"datestyle": true, "timezone": true, "intervalstyle": true,
	"extra_float_digits": true,
}

// Request is what the client asked for. Exactly one of Cancel and Parameters is
// set.
type Request struct {
	Cancel *Cancel
	// Parameters are the allowed startup parameters, without the user name.
	Parameters map[string]string
}

// Cancel is the key of a cancel request.
type Cancel struct {
	ProcessID uint32
	SecretKey uint32
}

// Read reads from the client until a startup message or a cancel request. An
// SSL and a GSS encryption request are each declined once.
func Read(c io.ReadWriter) (*Request, error) {
	declined := map[uint32]bool{}
	for {
		var head [4]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return nil, ErrMalformed
		}
		n := binary.BigEndian.Uint32(head[:])
		if n < 8 || n > MaxMessageBytes {
			return nil, ErrMalformed
		}
		body := make([]byte, n-4)
		if _, err := io.ReadFull(c, body); err != nil {
			return nil, ErrMalformed
		}
		switch code := binary.BigEndian.Uint32(body); code {
		case codeSSL, codeGSSEnc:
			if len(body) != 4 || declined[code] {
				return nil, ErrMalformed
			}
			declined[code] = true
			if _, err := c.Write([]byte{'N'}); err != nil {
				return nil, err
			}
		case codeCancel:
			if len(body) != 12 {
				return nil, ErrMalformed
			}
			return &Request{Cancel: &Cancel{
				ProcessID: binary.BigEndian.Uint32(body[4:]),
				SecretKey: binary.BigEndian.Uint32(body[8:]),
			}}, nil
		case codeProtocol30:
			params, err := parameters(body[4:])
			if err != nil {
				return nil, err
			}
			return &Request{Parameters: params}, nil
		default:
			return nil, ErrRefused
		}
	}
}

// parameters parses name and value pairs ended by an empty name.
func parameters(b []byte) (map[string]string, error) {
	out := map[string]string{}
	seen := map[string]bool{}
	for {
		name, rest, ok := bytes.Cut(b, []byte{0})
		if !ok {
			return nil, ErrMalformed
		}
		if len(name) == 0 {
			if len(rest) != 0 {
				return nil, ErrMalformed
			}
			return out, nil
		}
		value, rest, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return nil, ErrMalformed
		}
		b = rest
		key := strings.ToLower(string(name))
		if seen[key] {
			return nil, ErrMalformed
		}
		seen[key] = true
		switch {
		case key == "user":
		case allowed[key]:
			out[key] = string(value)
		default:
			// Includes replication and options, which change what the
			// connection may do.
			return nil, ErrRefused
		}
	}
}
