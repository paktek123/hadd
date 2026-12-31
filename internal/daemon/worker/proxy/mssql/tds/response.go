// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tds

import "encoding/binary"

// Tokens of a response.
const (
	tokenError     = 0xaa
	tokenInfo      = 0xab
	tokenLoginAck  = 0xad
	tokenEnvChange = 0xe3
	tokenDone      = 0xfd
	tokenDoneProc  = 0xfe
	tokenDoneIn    = 0xff

	envPacketSize = 4
	envRouting    = 20
)

// Status bits of a DONE token.
const (
	DoneError     = 0x0002
	DoneAttention = 0x0020
	DoneSrvError  = 0x0100
)

// DoneLen is the length of a DONE token since TDS 7.2.
const DoneLen = 13

// DoneStatus returns the status of the DONE token that ends a response. tail
// is the last DoneLen bytes of the payload of the response.
func DoneStatus(tail []byte) (uint16, error) {
	if len(tail) != DoneLen || tail[0] < tokenDone {
		return 0, malformed("response does not end with DONE")
	}
	return binary.LittleEndian.Uint16(tail[1:]), nil
}

// LoginResponse checks the response to a LOGIN7. It accepts a login that was
// acknowledged, without an error and without routing to another server, and
// returns the packet size the server chose, or 0.
func LoginResponse(b []byte) (packetSize int, err error) {
	acked := false
	for len(b) > 0 {
		token := b[0]
		switch token {
		case tokenError:
			return 0, malformed("login refused by the server")
		case tokenInfo, tokenLoginAck, tokenEnvChange:
			if len(b) < 3 || len(b) < 3+int(binary.LittleEndian.Uint16(b[1:])) {
				return 0, malformed("login token")
			}
			body := b[3 : 3+int(binary.LittleEndian.Uint16(b[1:]))]
			b = b[3+len(body):]
			switch {
			case token == tokenLoginAck:
				acked = true
			case token == tokenEnvChange && len(body) == 0:
				return 0, malformed("environment change")
			case token == tokenEnvChange && body[0] == envRouting:
				return 0, malformed("the server redirects to another server")
			case token == tokenEnvChange && body[0] == envPacketSize:
				if packetSize, err = envNumber(body[1:]); err != nil {
					return 0, err
				}
			}
		case tokenDone, tokenDoneProc, tokenDoneIn:
			if len(b) != DoneLen || !acked || binary.LittleEndian.Uint16(b[1:])&(DoneError|DoneSrvError) != 0 {
				return 0, malformed("login not accepted")
			}
			return packetSize, nil
		default:
			// Among others SSPI and federated authentication.
			return 0, malformed("unexpected login token")
		}
	}
	return 0, malformed("unfinished login response")
}

// envNumber reads the new value of an environment change as a packet size.
func envNumber(b []byte) (int, error) {
	if len(b) < 1 || len(b) < 1+2*int(b[0]) {
		return 0, malformed("packet size")
	}
	s, err := String(b[1 : 1+2*int(b[0])])
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > MaxPacketSize {
			return 0, malformed("packet size")
		}
		n = n*10 + int(c-'0')
	}
	if n < MinPacketSize || n > MaxPacketSize {
		return 0, malformed("packet size")
	}
	return n, nil
}

// LoginFailed is the response the worker gives a client whose session cannot
// be signed in. It says nothing of the server.
func LoginFailed() []byte {
	le := binary.LittleEndian
	message := UCS2("Login failed. hadd could not sign in to the database.")
	body := le.AppendUint32(nil, 18456)
	body = append(body, 1, 14)
	body = le.AppendUint16(body, uint16(len(message)/2))
	body = append(body, message...)
	body = append(body, 0, 0)
	body = le.AppendUint32(body, 1)
	b := append([]byte{tokenError}, le.AppendUint16(nil, uint16(len(body)))...)
	b = append(b, body...)
	done := make([]byte, DoneLen)
	done[0], done[1] = tokenDone, DoneError
	return append(b, done...)
}
