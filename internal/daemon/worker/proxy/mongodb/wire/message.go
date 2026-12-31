// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package wire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// Opcodes.
const (
	OpReply int32 = 1
	OpQuery int32 = 2004
	OpMsg   int32 = 2013
)

// Flag bits of OP_MSG. A receiver must refuse an unknown bit below 16.
const (
	FlagChecksumPresent uint32 = 1 << 0
	FlagMoreToCome      uint32 = 1 << 1

	requiredBits uint32 = 0xffff
)

const (
	headerLen = 16
	// MaxMessage is the largest message a MongoDB server accepts.
	MaxMessage = 48_000_000
)

// Message is one message.
type Message struct {
	RequestID  int32
	ResponseTo int32
	OpCode     int32
	Body       []byte
}

// Len is the length of the message on the wire.
func (m Message) Len() int { return headerLen + len(m.Body) }

// Read reads one message of at most limit bytes. It returns io.EOF when the
// stream ends between messages. Memory is taken as the bytes arrive, not from
// the length the sender claims.
func Read(r io.Reader, limit int) (Message, error) {
	var head [headerLen]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Message{}, err
	}
	n := int(int32(binary.LittleEndian.Uint32(head[0:])))
	if n <= headerLen || n > limit {
		return Message{}, fmt.Errorf("%w: length is out of bounds", ErrMalformed)
	}
	var body bytes.Buffer
	if _, err := io.CopyN(&body, r, int64(n-headerLen)); err != nil {
		return Message{}, io.ErrUnexpectedEOF
	}
	return Message{
		RequestID:  int32(binary.LittleEndian.Uint32(head[4:])),
		ResponseTo: int32(binary.LittleEndian.Uint32(head[8:])),
		OpCode:     int32(binary.LittleEndian.Uint32(head[12:])),
		Body:       body.Bytes(),
	}, nil
}

// Write writes m.
func Write(w io.Writer, m Message) error {
	b := make([]byte, 0, m.Len())
	for _, v := range []int32{int32(m.Len()), m.RequestID, m.ResponseTo, m.OpCode} {
		b = binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	_, err := w.Write(append(b, m.Body...))
	return err
}

// Msg is the content of an OP_MSG.
type Msg struct {
	Flags uint32
	// Body is the document of the section of kind 0.
	Body []byte
	// Sections are all sections as received, without the flags and checksum.
	Sections []byte
	// Sequences are the names of the document sequences, which a server reads
	// as fields of the body.
	Sequences []string
}

// ParseMsg reads the body of an OP_MSG. It needs exactly one section of kind 0
// and checks the framing of every document sequence.
func ParseMsg(b []byte) (Msg, error) {
	var m Msg
	if len(b) < 4 {
		return m, ErrMalformed
	}
	m.Flags = binary.LittleEndian.Uint32(b)
	b = b[4:]
	if m.Flags&requiredBits&^(FlagChecksumPresent|FlagMoreToCome) != 0 {
		return m, fmt.Errorf("%w: unknown flag", ErrMalformed)
	}
	if m.Flags&FlagChecksumPresent != 0 {
		// The checksum is dropped: the message is framed again when sent on.
		if len(b) < 4 {
			return m, ErrMalformed
		}
		b = b[:len(b)-4]
	}
	m.Sections = b
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		if len(b) < 4 {
			return m, ErrMalformed
		}
		n := int(int32(binary.LittleEndian.Uint32(b)))
		if n < 5 || n > len(b) {
			return m, ErrMalformed
		}
		switch kind {
		case 0:
			if m.Body != nil {
				return m, ErrMalformed
			}
			m.Body = b[:n]
		case 1:
			name, docs, ok := cstring(b[4:n])
			if !ok {
				return m, ErrMalformed
			}
			m.Sequences = append(m.Sequences, name)
			for len(docs) > 0 {
				size, ok := valueSize(TypeDocument, docs)
				if !ok {
					return m, ErrMalformed
				}
				docs = docs[size:]
			}
		default:
			return m, fmt.Errorf("%w: unknown section", ErrMalformed)
		}
		b = b[n:]
	}
	if m.Body == nil {
		return m, ErrMalformed
	}
	return m, nil
}

// MsgBody returns the body of an OP_MSG with the given flags and sections.
func MsgBody(flags uint32, sections []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, flags), sections...)
}

// DocBody returns the body of an OP_MSG that holds one document.
func DocBody(doc []byte) []byte { return MsgBody(0, append([]byte{0}, doc...)) }

// Query is the content of a legacy OP_QUERY, which drivers still use for the
// first handshake.
type Query struct {
	Collection string
	Document   []byte
}

// ParseQuery reads the body of an OP_QUERY.
func ParseQuery(b []byte) (Query, error) {
	var q Query
	if len(b) < 4 {
		return q, ErrMalformed
	}
	name, rest, ok := cstring(b[4:])
	if !ok || len(rest) < 8 {
		return q, ErrMalformed
	}
	rest = rest[8:]
	n, ok := valueSize(TypeDocument, rest)
	if !ok {
		return q, ErrMalformed
	}
	q.Collection, q.Document = name, rest[:n]
	// An optional field selector may follow.
	if rest = rest[n:]; len(rest) > 0 {
		if s, ok := valueSize(TypeDocument, rest); !ok || s != len(rest) {
			return q, ErrMalformed
		}
	}
	return q, nil
}

// ReplyBody returns the body of an OP_REPLY that holds one document.
func ReplyBody(doc []byte) []byte {
	// Flags (AwaitCapable), cursor id, starting from, number returned.
	b := binary.LittleEndian.AppendUint32(nil, 8)
	b = binary.LittleEndian.AppendUint64(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 1)
	return append(b, doc...)
}
