// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tds

import "encoding/binary"

// refusedNumber is the error number of a refused statement, permission denied.
const refusedNumber = 229

// maxRefusal bounds the text of a refusal, in UTF-16 code units.
const maxRefusal = 2000

// Refused is the response that tells a client its command was not run. message
// is shown to the client and must not quote the command.
func Refused(message string) []byte {
	le := binary.LittleEndian
	text := UCS2(message)
	text = text[:min(len(text), 2*maxRefusal)]
	body := le.AppendUint32(nil, refusedNumber)
	body = append(body, 1, 14)
	body = le.AppendUint16(body, uint16(len(text)/2))
	body = append(body, text...)
	// No server or procedure name, line 1.
	body = append(body, 0, 0)
	body = le.AppendUint32(body, 1)
	b := append([]byte{tokenError}, le.AppendUint16(nil, uint16(len(body)))...)
	b = append(b, body...)
	done := make([]byte, DoneLen)
	done[0], done[1] = tokenDone, DoneError
	return append(b, done...)
}
