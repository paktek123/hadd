// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package tds reads and writes the parts of the Tabular Data Stream protocol
// of SQL Server that the worker needs (docs/rfc/mssql-targets.md). Every
// length read from either side is bounded before memory is allocated, and no
// error quotes what was read.
package tds

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Packet types.
const (
	TypeSQLBatch     = 0x01
	TypeRPC          = 0x03
	TypeResponse     = 0x04
	TypeAttention    = 0x06
	TypeBulkLoad     = 0x07
	TypeTransManager = 0x0e
	TypeLogin7       = 0x10
	TypePreLogin     = 0x12
)

// Packet status bits.
const (
	StatusEOM                = 0x01
	StatusIgnore             = 0x02
	StatusResetConnection    = 0x08
	StatusResetKeepTransaton = 0x10
)

const (
	// HeaderLen is the length of a packet header.
	HeaderLen = 8
	// MinPacketSize and MaxPacketSize bound the negotiated packet size.
	MinPacketSize = 512
	MaxPacketSize = 32767
	// DefaultPacketSize is used before a login sets one.
	DefaultPacketSize = 4096
)

// ErrMalformed means something could not be parsed or was too long.
var ErrMalformed = errors.New("malformed TDS data")

func malformed(what string) error { return fmt.Errorf("%w: %s", ErrMalformed, what) }

// Packet is one packet, header included.
type Packet []byte

// Type is the packet type.
func (p Packet) Type() byte { return p[0] }

// Status holds the status bits.
func (p Packet) Status() byte { return p[1] }

// Payload is what follows the header.
func (p Packet) Payload() []byte { return p[HeaderLen:] }

// ReadPacket reads one packet. It returns io.EOF only when the stream ends
// between packets.
func ReadPacket(r io.Reader) (Packet, error) {
	var h [HeaderLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[2:4]))
	if n < HeaderLen || n > MaxPacketSize {
		return nil, malformed("packet length")
	}
	p := make(Packet, n)
	copy(p, h[:])
	if _, err := io.ReadFull(r, p[HeaderLen:]); err != nil {
		return nil, malformed("short packet")
	}
	return p, nil
}

// Message is the packets of one message.
type Message struct {
	Type byte
	// Status is the status of the first packet, without StatusEOM.
	Status  byte
	Payload []byte
}

// ReadMessage reads packets up to the end of a message of at most max bytes of
// payload. A message the sender marks to be ignored is refused.
func ReadMessage(r io.Reader, max int) (*Message, error) {
	var m *Message
	for {
		p, err := ReadPacket(r)
		if err != nil {
			if m != nil {
				return nil, malformed("unfinished message")
			}
			return nil, err
		}
		if m == nil {
			m = &Message{Type: p.Type(), Status: p.Status() &^ StatusEOM}
		}
		switch {
		case p.Type() != m.Type:
			return nil, malformed("packet type changed within a message")
		case p.Status()&StatusIgnore != 0:
			return nil, malformed("ignored message")
		case len(p.Payload()) > max-len(m.Payload):
			return nil, malformed("message too long")
		case len(p.Payload()) == 0 && p.Status()&StatusEOM == 0:
			return nil, malformed("empty packet")
		}
		m.Payload = append(m.Payload, p.Payload()...)
		if p.Status()&StatusEOM != 0 {
			return m, nil
		}
	}
}

// WriteMessage writes payload as packets of at most size bytes. status is set
// on the first packet.
func WriteMessage(w io.Writer, typ, status byte, payload []byte, size int) error {
	if size < MinPacketSize || size > MaxPacketSize {
		size = DefaultPacketSize
	}
	for id := byte(1); ; id++ {
		n := min(len(payload), size-HeaderLen)
		p := make([]byte, HeaderLen+n)
		p[0], p[1], p[6] = typ, status, id
		status = 0
		if n == len(payload) {
			p[1] |= StatusEOM
		}
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		copy(p[HeaderLen:], payload[:n])
		if _, err := w.Write(p); err != nil {
			return err
		}
		payload = payload[n:]
		if p[1]&StatusEOM != 0 {
			return nil
		}
	}
}
