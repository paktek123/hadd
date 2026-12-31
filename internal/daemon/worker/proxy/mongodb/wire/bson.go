// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package wire reads and writes the parts of the MongoDB wire protocol the
// worker relay needs: OP_MSG, the OP_QUERY handshake and enough BSON to walk
// the top level of a document.
package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
)

// ErrMalformed means bytes that are not the protocol this package reads.
var ErrMalformed = errors.New("malformed MongoDB message")

// BSON element types that are read or written here.
const (
	TypeDouble   byte = 0x01
	TypeString   byte = 0x02
	TypeDocument byte = 0x03
	TypeArray    byte = 0x04
	TypeBinary   byte = 0x05
	TypeBool     byte = 0x08
	TypeDateTime byte = 0x09
	TypeInt32    byte = 0x10
	TypeInt64    byte = 0x12
)

// Element is one top level element of a document. Value aliases the document.
type Element struct {
	Type  byte
	Name  string
	Value []byte
}

// Elements returns the top level elements of doc, which must be exactly one
// document. Nested documents are only checked for their length, as the server
// reads them.
func Elements(doc []byte) ([]Element, error) {
	if len(doc) < 5 || int64(binary.LittleEndian.Uint32(doc)) != int64(len(doc)) || doc[len(doc)-1] != 0 {
		return nil, ErrMalformed
	}
	var out []Element
	b := doc[4 : len(doc)-1]
	for len(b) > 0 {
		t := b[0]
		name, rest, ok := cstring(b[1:])
		if !ok {
			return nil, ErrMalformed
		}
		n, ok := valueSize(t, rest)
		if !ok || n > len(rest) {
			return nil, ErrMalformed
		}
		out = append(out, Element{Type: t, Name: name, Value: rest[:n]})
		b = rest[n:]
	}
	return out, nil
}

func cstring(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

// valueSize returns the length of the value of type t at the start of b.
func valueSize(t byte, b []byte) (int, bool) {
	// prefixed returns extra plus the length that starts b.
	prefixed := func(extra, minimum int) (int, bool) {
		if len(b) < 4 {
			return 0, false
		}
		n := int32(binary.LittleEndian.Uint32(b))
		if int(n) < minimum || int(n) > len(b) {
			return 0, false
		}
		return int(n) + extra, true
	}
	switch t {
	case 0x06, 0x0a, 0x7f, 0xff:
		return 0, true
	case TypeBool:
		return 1, true
	case TypeInt32:
		return 4, true
	case TypeDouble, TypeDateTime, 0x11, TypeInt64:
		return 8, true
	case 0x07:
		return 12, true
	case 0x13:
		return 16, true
	case TypeString, 0x0d, 0x0e:
		return prefixed(4, 1)
	case TypeDocument, TypeArray, 0x0f:
		return prefixed(0, 5)
	case TypeBinary:
		return prefixed(5, 0)
	case 0x0c:
		return prefixed(16, 1)
	case 0x0b:
		_, rest, ok := cstring(b)
		if !ok {
			return 0, false
		}
		_, rest, ok = cstring(rest)
		return len(b) - len(rest), ok
	}
	return 0, false
}

// Lookup returns the first element of doc named name.
func Lookup(doc []byte, name string) (Element, bool) {
	els, err := Elements(doc)
	if err != nil {
		return Element{}, false
	}
	for _, e := range els {
		if e.Name == name {
			return e, true
		}
	}
	return Element{}, false
}

// Int returns a numeric or boolean value as an integer.
func (e Element) Int() (int64, bool) {
	switch {
	case e.Type == TypeInt32 && len(e.Value) == 4:
		return int64(int32(binary.LittleEndian.Uint32(e.Value))), true
	case e.Type == TypeInt64 && len(e.Value) == 8:
		return int64(binary.LittleEndian.Uint64(e.Value)), true
	case e.Type == TypeDouble && len(e.Value) == 8:
		f := math.Float64frombits(binary.LittleEndian.Uint64(e.Value))
		if f != math.Trunc(f) || math.Abs(f) > 1<<53 {
			return 0, false
		}
		return int64(f), true
	case e.Type == TypeBool && len(e.Value) == 1:
		return int64(e.Value[0]), true
	}
	return 0, false
}

// Str returns a string value.
func (e Element) Str() (string, bool) {
	if e.Type != TypeString || len(e.Value) < 5 || e.Value[len(e.Value)-1] != 0 {
		return "", false
	}
	return string(e.Value[4 : len(e.Value)-1]), true
}

// Bytes returns the data of a binary value.
func (e Element) Bytes() ([]byte, bool) {
	if e.Type != TypeBinary || len(e.Value) < 5 {
		return nil, false
	}
	return e.Value[5:], true
}

// Field is a field of a document to build. Value is a string, bool, int32,
// int64, float64, []byte, DateTime or Doc.
type Field struct {
	Name  string
	Value any
}

// DateTime is milliseconds since the Unix epoch.
type DateTime int64

// Doc is a document to build, in order.
type Doc []Field

// Encode returns the BSON of d. A value of a type that is not listed on Field
// is a programming error and panics.
func (d Doc) Encode() []byte {
	b := make([]byte, 4)
	add := func(t byte, name string) { b = append(append(append(b, t), name...), 0) }
	for _, f := range d {
		switch v := f.Value.(type) {
		case string:
			add(TypeString, f.Name)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1))
			b = append(append(b, v...), 0)
		case bool:
			add(TypeBool, f.Name)
			if v {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		case int32:
			add(TypeInt32, f.Name)
			b = binary.LittleEndian.AppendUint32(b, uint32(v))
		case int64:
			add(TypeInt64, f.Name)
			b = binary.LittleEndian.AppendUint64(b, uint64(v))
		case float64:
			add(TypeDouble, f.Name)
			b = binary.LittleEndian.AppendUint64(b, math.Float64bits(v))
		case DateTime:
			add(TypeDateTime, f.Name)
			b = binary.LittleEndian.AppendUint64(b, uint64(v))
		case []byte:
			add(TypeBinary, f.Name)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(v)))
			b = append(append(b, 0), v...)
		case Doc:
			add(TypeDocument, f.Name)
			b = append(b, v.Encode()...)
		default:
			panic("wire: unsupported value type")
		}
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}
