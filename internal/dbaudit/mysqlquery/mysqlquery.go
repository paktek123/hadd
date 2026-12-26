// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package mysqlquery reads the statements a MySQL client sends in the command
// phase of an unencrypted, uncompressed connection, for query auditing. It is
// not wired into a proxy.
package mysqlquery

import "errors"

// MaxStatementBytes is the largest command payload the reader accepts.
const MaxStatementBytes = 1 << 20

const (
	comQuery       = 0x03
	comStmtPrepare = 0x16
)

var (
	// ErrPacketTooLarge is returned for a packet over MaxStatementBytes, which
	// includes any command split over several packets.
	ErrPacketTooLarge = errors.New("mysqlquery: packet is too large")
	// ErrMalformed is returned for a command packet with no command.
	ErrMalformed = errors.New("mysqlquery: malformed packet")
)

// Reader splits the client stream into packets. After an error it stays failed.
// The connection phase must not be fed, and the capability
// CLIENT_QUERY_ATTRIBUTES must not have been negotiated, as it changes the
// layout of a query.
type Reader struct {
	buf []byte
	err error
}

// Feed adds bytes from the client and returns the statements of the query and
// prepare commands completed by them, in order.
func (r *Reader) Feed(p []byte) ([]string, error) {
	if r.err != nil {
		return nil, r.err
	}
	r.buf = append(r.buf, p...)
	var out []string
	off := 0
	for len(r.buf)-off >= 4 {
		n := int(r.buf[off]) | int(r.buf[off+1])<<8 | int(r.buf[off+2])<<16
		seq := r.buf[off+3]
		if n > MaxStatementBytes {
			return r.fail(out, ErrPacketTooLarge)
		}
		if len(r.buf)-off < 4+n {
			break
		}
		body := r.buf[off+4 : off+4+n]
		off += 4 + n
		// A command starts a new sequence; later numbers carry other data,
		// such as the rows of a LOAD DATA LOCAL.
		if seq != 0 {
			continue
		}
		if n == 0 {
			return r.fail(out, ErrMalformed)
		}
		if body[0] == comQuery || body[0] == comStmtPrepare {
			out = append(out, string(body[1:]))
		}
	}
	r.buf = append(r.buf[:0], r.buf[off:]...)
	return out, nil
}

func (r *Reader) fail(out []string, err error) ([]string, error) {
	r.err, r.buf = err, nil
	return out, err
}
