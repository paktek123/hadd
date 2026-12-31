// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tds

import "encoding/binary"

// PRELOGIN option tokens.
const (
	PreLoginVersion    = 0x00
	PreLoginEncryption = 0x01
	PreLoginInstance   = 0x02
	PreLoginThreadId   = 0x03
	PreLoginMARS       = 0x04

	preLoginEnd = 0xff
)

// Values of the encryption option.
const (
	EncryptOff    = 0x00
	EncryptOn     = 0x01
	EncryptNotSup = 0x02
	EncryptReq    = 0x03
)

// PreLoginOption is one option of a PRELOGIN message.
type PreLoginOption struct {
	Token byte
	Data  []byte
}

// PreLogin encodes a PRELOGIN message.
func PreLogin(options ...PreLoginOption) []byte {
	offset := len(options)*5 + 1
	var head, data []byte
	for _, o := range options {
		head = append(head, o.Token)
		head = binary.BigEndian.AppendUint16(head, uint16(offset+len(data)))
		head = binary.BigEndian.AppendUint16(head, uint16(len(o.Data)))
		data = append(data, o.Data...)
	}
	return append(append(head, preLoginEnd), data...)
}

// ParsePreLogin reads the options of a PRELOGIN message.
func ParsePreLogin(b []byte) (map[byte][]byte, error) {
	options := map[byte][]byte{}
	for i := 0; ; i += 5 {
		if i >= len(b) {
			return nil, malformed("prelogin without end")
		}
		if b[i] == preLoginEnd {
			return options, nil
		}
		if i+5 > len(b) {
			return nil, malformed("prelogin option")
		}
		offset, n := int(binary.BigEndian.Uint16(b[i+1:])), int(binary.BigEndian.Uint16(b[i+3:]))
		if _, seen := options[b[i]]; seen || offset+n > len(b) {
			return nil, malformed("prelogin option")
		}
		options[b[i]] = b[offset : offset+n]
	}
}
