// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package commands decides which MySQL commands a proxied session may send.
// Only listed commands pass, so that a session cannot change its user, read a
// replication stream or administer the server through protocol commands, and a
// server request for a client file is recognised. Nothing calls it yet.
package commands

import "errors"

var (
	// ErrRefused means the command is not allowed in a proxied session.
	ErrRefused = errors.New("mysql command refused")
	// ErrMalformed means the packet has no command.
	ErrMalformed = errors.New("malformed mysql command")
)

// allowed maps a command byte to its audit name.
var allowed = map[byte]string{
	0x01: "quit",
	0x02: "init_db",
	0x03: "query",
	0x04: "field_list",
	0x09: "statistics",
	0x0e: "ping",
	0x16: "prepare",
	0x17: "execute",
	0x18: "send_long_data",
	0x19: "close",
	0x1a: "reset",
	0x1b: "set_option",
	0x1c: "fetch",
	0x1f: "reset_connection",
}

// Check returns the name of the command that starts the payload of a command
// packet. Every command that is not listed is refused, including
// COM_CHANGE_USER; the proxy then ends the session.
func Check(payload []byte) (string, error) {
	if len(payload) == 0 {
		return "", ErrMalformed
	}
	name, ok := allowed[payload[0]]
	if !ok {
		return "", ErrRefused
	}
	return name, nil
}

// IsLocalInfileRequest reports whether the first packet of a server response
// asks the client for a local file. The proxy clears CLIENT_LOCAL_FILES, and
// ends the session if a server asks anyway.
func IsLocalInfileRequest(payload []byte) bool {
	return len(payload) > 0 && payload[0] == 0xfb
}
