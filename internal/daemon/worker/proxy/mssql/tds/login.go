// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tds

import (
	"encoding/binary"
	"unicode/utf16"
)

const (
	// The versions accepted of a client: TDS 7.2 to 7.4.
	version72 = 0x72090002
	version74 = 0x74000004

	login7FixedLen = 94
	// maxNameChars bounds every name of a LOGIN7.
	maxNameChars = 128
)

// Login is what a LOGIN7 message says, without any credential.
type Login struct {
	TDSVersion uint32
	PacketSize int
	ClientProg uint32
	ClientPID  uint32

	Flags1, Flags2, TypeFlags, Flags3 byte

	TimeZone uint32
	LCID     uint32

	HostName, AppName, ServerName, Library, Language, Database string
}

// UCS2 encodes s as little endian UTF-16.
func UCS2(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// String decodes little endian UTF-16.
func String(b []byte) (string, error) {
	if len(b)%2 != 0 {
		return "", malformed("odd length text")
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u)), nil
}

// ParseLogin reads the LOGIN7 of a client. The user name and password are not
// read. A login that asks for another kind of authentication, attaches a
// database file, changes a password or uses an unusual data format is refused.
func ParseLogin(b []byte) (*Login, error) {
	if len(b) < login7FixedLen || int(binary.LittleEndian.Uint32(b)) != len(b) {
		return nil, malformed("login length")
	}
	le := binary.LittleEndian
	l := &Login{
		TDSVersion: le.Uint32(b[4:]),
		PacketSize: int(le.Uint32(b[8:])),
		ClientProg: le.Uint32(b[12:]),
		ClientPID:  le.Uint32(b[16:]),
		Flags1:     b[24], Flags2: b[25], TypeFlags: b[26], Flags3: b[27],
		TimeZone: le.Uint32(b[28:]),
		LCID:     le.Uint32(b[32:]),
	}
	const (
		byteOrderCharFloat = 0x0f
		integratedSecurity = 0x80
		changePassword     = 0x01
	)
	switch {
	case l.TDSVersion < version72:
		return nil, malformed("TDS version before 7.2")
	case l.Flags1&byteOrderCharFloat != 0:
		return nil, malformed("unsupported data format")
	case l.Flags2&integratedSecurity != 0:
		return nil, malformed("integrated authentication")
	case l.Flags3&changePassword != 0:
		return nil, malformed("password change")
	// The SSPI data, the database file and the new password.
	case le.Uint16(b[80:]) != 0, le.Uint16(b[84:]) != 0, le.Uint16(b[88:]) != 0, le.Uint32(b[90:]) != 0:
		return nil, malformed("unsupported login data")
	}
	l.TDSVersion = min(l.TDSVersion, version74)
	l.PacketSize = max(MinPacketSize, min(l.PacketSize, MaxPacketSize))
	for _, f := range []struct {
		at  int
		dst *string
	}{{36, &l.HostName}, {48, &l.AppName}, {52, &l.ServerName}, {60, &l.Library}, {64, &l.Language}, {68, &l.Database}} {
		offset, chars := int(le.Uint16(b[f.at:])), int(le.Uint16(b[f.at+2:]))
		if chars > maxNameChars || offset+2*chars > len(b) {
			return nil, malformed("login name")
		}
		s, err := String(b[offset : offset+2*chars])
		if err != nil {
			return nil, err
		}
		*f.dst = s
	}
	return l, nil
}

// Encode builds the LOGIN7 the worker sends, with user and password as the
// credential. No feature extension is requested.
func (l *Login) Encode(user, password string) ([]byte, error) {
	const (
		language, odbc = 0x01, 0x02
		// The binary XML (0x02) and unknown collation handling (0x08) bits of
		// Flags3. Among the others, 0x04 asks for a user instance.
		flags3Kept = 0x0a
	)
	le := binary.LittleEndian
	b := make([]byte, login7FixedLen)
	le.PutUint32(b[4:], l.TDSVersion)
	le.PutUint32(b[8:], uint32(l.PacketSize))
	le.PutUint32(b[12:], l.ClientProg)
	le.PutUint32(b[16:], l.ClientPID)
	b[24], b[25], b[26], b[27] = l.Flags1, l.Flags2&(language|odbc), l.TypeFlags, l.Flags3&flags3Kept
	le.PutUint32(b[28:], l.TimeZone)
	le.PutUint32(b[32:], l.LCID)

	secret := UCS2(password)
	for i, c := range secret {
		secret[i] = (c<<4 | c>>4) ^ 0xa5
	}
	name := UCS2(user)
	if len(name) == 0 || len(name) > 2*maxNameChars || len(secret) == 0 || len(secret) > 2*maxNameChars {
		return nil, malformed("credential length")
	}
	// The offset and length pairs, in the order of the message.
	for _, f := range []struct {
		at   int
		data []byte
	}{
		{36, UCS2(l.HostName)},
		{40, name},
		{44, secret},
		{48, UCS2(l.AppName)},
		{52, UCS2(l.ServerName)},
		{56, nil},
		{60, UCS2(l.Library)},
		{64, UCS2(l.Language)},
		{68, UCS2(l.Database)},
		{78, nil},
		{82, nil},
		{86, nil},
	} {
		le.PutUint16(b[f.at:], uint16(len(b)))
		le.PutUint16(b[f.at+2:], uint16(len(f.data)/2))
		b = append(b, f.data...)
	}
	le.PutUint32(b, uint32(len(b)))
	return b, nil
}
