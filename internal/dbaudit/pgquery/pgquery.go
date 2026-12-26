// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package pgquery reads the statements a PostgreSQL client sends, from the
// client side of an already started, unencrypted protocol 3 stream, for query
// auditing. It is not wired into a proxy.
package pgquery

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// MaxMessageBytes is the largest message the reader accepts.
const MaxMessageBytes = 1 << 20

var (
	// ErrMessageTooLarge is returned for a message over MaxMessageBytes.
	ErrMessageTooLarge = errors.New("pgquery: message is too large")
	// ErrMalformed is returned for a message that does not follow the protocol.
	ErrMalformed = errors.New("pgquery: malformed message")
)

// Reader splits the client stream into messages. After an error it stays
// failed: statements can no longer be seen, so a caller that must audit has to
// end the session.
type Reader struct {
	buf []byte
	err error
}

// Feed adds bytes from the client and returns the statements of the Query and
// Parse messages completed by them, in order. Messages may be split across
// calls in any way. The startup phase must not be fed.
func (r *Reader) Feed(p []byte) ([]string, error) {
	if r.err != nil {
		return nil, r.err
	}
	r.buf = append(r.buf, p...)
	var out []string
	off := 0
	for len(r.buf)-off >= 5 {
		kind := r.buf[off]
		// The length counts itself but not the type byte.
		n := binary.BigEndian.Uint32(r.buf[off+1 : off+5])
		switch {
		case n < 4:
			return r.fail(out, ErrMalformed)
		case n > MaxMessageBytes:
			return r.fail(out, ErrMessageTooLarge)
		}
		end := off + 1 + int(n)
		if len(r.buf) < end {
			break
		}
		body := r.buf[off+5 : end]
		off = end
		switch kind {
		case 'Q':
			i := bytes.IndexByte(body, 0)
			if i != len(body)-1 || i < 0 {
				return r.fail(out, ErrMalformed)
			}
			out = append(out, string(body[:i]))
		case 'P':
			// Statement name, then the query, then parameter types.
			name := bytes.IndexByte(body, 0)
			if name < 0 {
				return r.fail(out, ErrMalformed)
			}
			q := bytes.IndexByte(body[name+1:], 0)
			if q < 0 {
				return r.fail(out, ErrMalformed)
			}
			out = append(out, string(body[name+1:name+1+q]))
		}
	}
	r.buf = append(r.buf[:0], r.buf[off:]...)
	return out, nil
}

// fail returns the statements read before the bad message with the error.
func (r *Reader) fail(out []string, err error) ([]string, error) {
	r.err, r.buf = err, nil
	return out, err
}
