// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Masking of what a server sends, as set out in docs/rfc/data-masking.md. Only
// text can be scanned, so a masked connection refuses every way of asking for
// something else.

// maxMasked bounds a message that is read whole to be masked or checked.
const maxMasked = 16<<20 - 1

// Masker masks the values the server sends.
type Masker interface {
	Value([]byte) ([]byte, error)
	Flush() error
}

var (
	errBinary      = fmt.Errorf("%w: binary results are not supported on a masked target", ErrRefused)
	errNamedPortal = fmt.Errorf("%w: named portals are not supported on a masked target", ErrRefused)
	errBadMessage  = fmt.Errorf("%w: malformed message", ErrRefused)
)

// reader takes the fields of a message. ok turns false, and stays so, when a
// field is missing.
type reader struct {
	b  []byte
	ok bool
}

func (r *reader) next(n int) []byte {
	if !r.ok || n < 0 || n > len(r.b) {
		r.ok = false
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) int16() int {
	if v := r.next(2); v != nil {
		return int(binary.BigEndian.Uint16(v))
	}
	return 0
}

func (r *reader) int32() int {
	if v := r.next(4); v != nil {
		return int(int32(binary.BigEndian.Uint32(v)))
	}
	return 0
}

func (r *reader) cstring() []byte {
	i := bytes.IndexByte(r.b, 0)
	if i < 0 {
		r.ok = false
		return nil
	}
	v := r.next(i + 1)
	return v[:i]
}

func (r *reader) done() bool { return r.ok && len(r.b) == 0 }

// checkMaskedRequest refuses a client message that could bring back something
// that can not be scanned. A named portal is refused because an SQL command can
// replace it with a binary cursor of the same name. Function calls are not
// among the messages the relay accepts at all.
func checkMaskedRequest(kind byte, body []byte) error {
	r := &reader{b: body, ok: true}
	switch kind {
	case 'B':
		if len(r.cstring()) != 0 {
			return errNamedPortal
		}
		r.cstring()           // statement
		r.next(2 * r.int16()) // parameter formats
		for n := r.int16(); n > 0 && r.ok; n-- {
			if size := r.int32(); size != -1 {
				r.next(size)
			}
		}
		for n := r.int16(); n > 0 && r.ok; n-- {
			if r.int16() != 0 {
				return errBinary
			}
		}
		if !r.done() {
			return errBadMessage
		}
	case 'E':
		if len(r.cstring()) != 0 {
			return errNamedPortal
		}
	}
	return nil
}

// maskMessage returns a server message with its text masked. A message of a
// type it does not know is refused, COPY ... TO STDOUT and function call
// results among them.
func maskMessage(m Masker, kind byte, body []byte) ([]byte, error) {
	r := &reader{b: body, ok: true}
	out := make([]byte, 0, len(body))
	var err error
	value := func(v []byte) []byte {
		if err != nil {
			return nil
		}
		var masked []byte
		masked, err = m.Value(v)
		return masked
	}
	cstring := func(v []byte) { out = append(append(out, v...), 0) }

	switch kind {
	case '1', '2', '3', 'n', 's', 'I', 't', 'C', 'G', 'Z':
		return body, nil
	case 'D': // DataRow
		n := r.int16()
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		for ; n > 0 && r.ok; n-- {
			size := r.int32()
			if size == -1 {
				out = binary.BigEndian.AppendUint32(out, 0xffffffff)
				continue
			}
			v := value(r.next(size))
			out = binary.BigEndian.AppendUint32(out, uint32(len(v)))
			out = append(out, v...)
		}
	case 'T': // RowDescription
		n := r.int16()
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		for ; n > 0 && r.ok; n-- {
			cstring(value(r.cstring()))
			fixed := r.next(18)
			if r.ok && binary.BigEndian.Uint16(fixed[16:]) != 0 {
				return nil, errBinary
			}
			out = append(out, fixed...)
		}
	case 'E', 'N': // ErrorResponse, NoticeResponse
		for r.ok {
			field := r.next(1)
			if !r.ok {
				break
			}
			out = append(out, field[0])
			if field[0] == 0 {
				break
			}
			v := r.cstring()
			// The severities and the SQLSTATE are fixed words.
			if f := field[0]; f != 'S' && f != 'V' && f != 'C' {
				v = value(v)
			}
			cstring(v)
		}
	case 'A': // NotificationResponse
		out = append(out, r.next(4)...)
		cstring(value(r.cstring()))
		cstring(value(r.cstring()))
	case 'S': // ParameterStatus
		cstring(r.cstring())
		cstring(value(r.cstring()))
	default:
		return nil, fmt.Errorf("%w: message type is not supported on a masked target", ErrRefused)
	}
	if err != nil {
		return nil, err
	}
	if !r.done() || len(out) > maxMasked {
		return nil, errBadMessage
	}
	return out, nil
}
