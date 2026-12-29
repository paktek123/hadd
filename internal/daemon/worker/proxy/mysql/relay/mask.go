// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// Masking of what a server sends, as set out in docs/rfc/data-masking.md. Only
// text can be scanned, so a masked connection refuses the binary protocol of
// prepared statements and every character set that does not write ASCII as
// ASCII.

// Masker masks the values the server sends.
type Masker interface {
	Value([]byte) ([]byte, error)
	Flush() error
}

var errUnscannable = fmt.Errorf("%w: a response can not be scanned on a masked target", ErrRefused)

// maskedCommand reports whether a command is allowed on a masked connection.
// The others answer with binary rows or with column defaults.
func maskedCommand(name string) bool {
	switch name {
	case "prepare", "execute", "fetch", "send_long_data", "field_list":
		return false
	}
	return true
}

// scannableCollation reports whether a column of this collation is utf8mb4,
// utf8mb3, latin1, ascii or binary.
func scannableCollation(id uint16) bool {
	switch id {
	case 5, 8, 11, 15, 31, 33, 45, 46, 47, 48, 49, 63, 65, 76, 83, 94:
		return true
	}
	return (id >= 192 && id <= 215) || id == 223 || (id >= 224 && id <= 247) || (id >= 255 && id <= 323)
}

// lenenc reads a length encoded integer and returns its value and its size.
func lenenc(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	size := 1
	switch b[0] {
	case 0xfb, 0xff:
		return 0, 0, false
	case 0xfc:
		size = 3
	case 0xfd:
		size = 4
	case 0xfe:
		size = 9
	default:
		return uint64(b[0]), 1, true
	}
	if len(b) < size {
		return 0, 0, false
	}
	var v [8]byte
	copy(v[:], b[1:size])
	return binary.LittleEndian.Uint64(v[:]), size, true
}

func lenencString(b []byte) (v, rest []byte, ok bool) {
	n, size, ok := lenenc(b)
	if !ok || n > uint64(len(b)-size) {
		return nil, nil, false
	}
	return b[size : size+int(n)], b[size+int(n):], true
}

func appendString(out, v []byte) []byte {
	switch n := len(v); {
	case n < 0xfb:
		out = append(out, byte(n))
	case n < 1<<16:
		out = append(out, 0xfc, byte(n), byte(n>>8))
	default:
		out = append(out, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	}
	return append(out, v...)
}

// mask reads the rest of a server packet and masks its text. atStart and inRows
// say where in a result the packet is.
func (s *session) mask(p *packet, command string, atStart, inRows bool) error {
	if p.continued || p.length >= maxFullPacket {
		return fmt.Errorf("%w: a packet is too large to mask", ErrRefused)
	}
	payload := append(make([]byte, 0, p.length), p.peek...)
	payload = payload[:p.length]
	if _, err := io.ReadFull(s.server, payload[len(p.peek):]); err != nil {
		return err
	}
	out, err := maskPayload(s.cfg.Mask, *p, payload, command, atStart, inRows)
	if err != nil {
		return err
	}
	if len(out) >= maxFullPacket {
		return fmt.Errorf("%w: a packet is too large to mask", ErrRefused)
	}
	p.head[0], p.head[1], p.head[2] = byte(len(out)), byte(len(out)>>8), byte(len(out)>>16)
	p.peek, p.rest, p.length = out, 0, len(out)
	return nil
}

func maskPayload(m Masker, p packet, b []byte, command string, atStart, inRows bool) ([]byte, error) {
	// message masks text the server words itself. It is in the character set
	// of the results, which the client chooses: a NUL byte shows one that can
	// not be scanned.
	message := func(v []byte) ([]byte, error) {
		if bytes.IndexByte(v, 0) >= 0 {
			return nil, errUnscannable
		}
		return m.Value(v)
	}
	if command == "statistics" {
		return message(b)
	}
	if _, failed := p.failed(); failed {
		from := 3
		if len(b) >= 9 && b[3] == '#' {
			from = 9
		}
		v, err := message(b[from:])
		if err != nil {
			return nil, err
		}
		return append(b[:from:from], v...), nil
	}
	if _, eof := p.eof(); eof {
		return b, nil
	}
	switch {
	case atStart && len(b) > 0 && b[0] == 0x00: // OK packet
		from := 1
		for range 2 { // affected rows, last insert id
			_, size, ok := lenenc(b[from:])
			if !ok {
				return nil, errUnscannable
			}
			from += size
		}
		from += 4 // status and warnings
		if from > len(b) {
			return nil, errUnscannable
		}
		v, err := message(b[from:])
		if err != nil {
			return nil, err
		}
		return append(b[:from:from], v...), nil
	case atStart: // column count
		if _, size, ok := lenenc(b); !ok || size != len(b) {
			return nil, errUnscannable
		}
		return b, nil
	case inRows:
		var out []byte
		for len(b) > 0 {
			if b[0] == 0xfb { // NULL
				out, b = append(out, 0xfb), b[1:]
				continue
			}
			v, rest, ok := lenencString(b)
			if !ok {
				return nil, errUnscannable
			}
			masked, err := m.Value(v)
			if err != nil {
				return nil, err
			}
			out, b = appendString(out, masked), rest
		}
		return out, nil
	default: // column definition
		var out []byte
		for range 6 { // catalog, schema, table, original table, name, original name
			v, rest, ok := lenencString(b)
			if !ok {
				return nil, errUnscannable
			}
			masked, err := message(v)
			if err != nil {
				return nil, err
			}
			out, b = appendString(out, masked), rest
		}
		if len(b) < 3 || b[0] != 0x0c || !scannableCollation(binary.LittleEndian.Uint16(b[1:])) {
			return nil, errUnscannable
		}
		return append(out, b...), nil
	}
}
