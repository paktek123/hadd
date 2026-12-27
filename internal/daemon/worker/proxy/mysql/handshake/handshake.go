// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package handshake performs both MySQL logins of a proxied session, so that
// the client never holds the database credential. Upstream logs in to the
// server over TLS with the injected credential; ReadClient and Accept answer
// the client, whose user name and authentication data are discarded. Nothing
// calls it yet. It fails closed, and no error contains the password or text
// sent by either side.
package handshake

import (
	"encoding/binary"
	"errors"
	"io"
)

// maxPayload bounds a packet of the connection phase.
const maxPayload = 16 * 1024

// Capability flags used by the package.
const (
	clientLongPassword     uint32 = 1 << 0
	clientLongFlag         uint32 = 1 << 2
	clientConnectWithDB    uint32 = 1 << 3
	clientCompress         uint32 = 1 << 5
	clientLocalFiles       uint32 = 1 << 7
	clientProtocol41       uint32 = 1 << 9
	clientSSL              uint32 = 1 << 11
	clientTransactions     uint32 = 1 << 13
	clientSecureConnection uint32 = 1 << 15
	clientMultiResults     uint32 = 1 << 17
	clientPluginAuth       uint32 = 1 << 19
	clientLenencAuthData   uint32 = 1 << 21
)

const (
	nativePlugin  = "mysql_native_password"
	cachingPlugin = "caching_sha2_password"
	charsetUTF8   = 45 // utf8mb4_general_ci
)

var (
	// ErrRefused means a side asked for, or did, something that is not
	// accepted.
	ErrRefused = errors.New("mysql login refused")
	// ErrServer means the server answered the login with an error.
	ErrServer = errors.New("mysql server rejected the login")
	// ErrMalformed means a packet did not follow the protocol.
	ErrMalformed = errors.New("malformed mysql packet")
)

// readPacket reads one packet and checks its sequence number.
func readPacket(r io.Reader, seq uint8) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, ErrMalformed
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if n == 0 || n > maxPayload || head[3] != seq {
		return nil, ErrMalformed
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, ErrMalformed
	}
	return p, nil
}

func writePacket(w io.Writer, seq uint8, p []byte) error {
	b := append([]byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), seq}, p...)
	_, err := w.Write(b)
	return err
}

// buffer reads fields from a payload. After a short read ok stays false.
type buffer struct {
	b   []byte
	bad bool
}

func (b *buffer) next(n int) []byte {
	if b.bad || n < 0 || n > len(b.b) {
		b.bad = true
		return nil
	}
	out := b.b[:n]
	b.b = b.b[n:]
	return out
}

func (b *buffer) uint8() uint8 {
	if p := b.next(1); p != nil {
		return p[0]
	}
	return 0
}

func (b *buffer) uint16() uint16 {
	if p := b.next(2); p != nil {
		return binary.LittleEndian.Uint16(p)
	}
	return 0
}

func (b *buffer) uint32() uint32 {
	if p := b.next(4); p != nil {
		return binary.LittleEndian.Uint32(p)
	}
	return 0
}

// cstring reads up to and including a NUL.
func (b *buffer) cstring() string {
	for i, c := range b.b {
		if c == 0 {
			out := string(b.b[:i])
			b.b = b.b[i+1:]
			return out
		}
	}
	b.bad = true
	return ""
}
