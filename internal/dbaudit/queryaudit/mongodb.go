// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package queryaudit

import "regexp"

// The record of a MongoDB command (docs/rfc/mongodb-targets.md). Verb holds the
// command name when it is in a fixed list, and Bytes the length of the message.
const (
	MongoDB = "mongodb"

	CommandCommand = "command"

	// OutcomeRefused marks a command the worker did not pass to the database.
	OutcomeRefused = "refused"
)

var (
	// A MongoDB error code.
	mongoCodeRe = regexp.MustCompile(`^[0-9]{1,10}$`)

	// Command names that may appear in a record, including refused ones worth
	// naming. Anything else is recorded as "other", as a client chooses it.
	mongoCommands = map[string]bool{
		"abortTransaction": true, "aggregate": true, "applyOps": true, "authenticate": true,
		"buildInfo": true, "buildinfo": true, "collMod": true, "collStats": true,
		"commitTransaction": true, "connectionStatus": true, "count": true, "create": true,
		"createIndexes": true, "createRole": true, "createUser": true, "dbStats": true,
		"delete": true, "distinct": true, "drop": true, "dropDatabase": true,
		"dropIndexes": true, "dropRole": true, "dropUser": true, "endSessions": true,
		"explain": true, "find": true, "findAndModify": true, "getMore": true,
		"grantRolesToUser": true, "insert": true, "killCursors": true, "listCollections": true,
		"listDatabases": true, "listIndexes": true, "logout": true, "ping": true,
		"renameCollection": true, "saslContinue": true, "saslStart": true, "shutdown": true,
		"update": true, "updateRole": true, "updateUser": true,
	}
)

// NewCommand builds the record of a MongoDB command. name is only kept when it
// is in the list. errorCode is the code of a failed command, or empty.
func NewCommand(sessionId, connectionId, name string, bytes int, errorCode string) (Record, error) {
	if !idRe.MatchString(sessionId) || !idRe.MatchString(connectionId) || bytes < 0 ||
		(errorCode != "" && !mongoCodeRe.MatchString(errorCode)) {
		return Record{}, ErrInvalid
	}
	if !mongoCommands[name] {
		name = verbOther
	}
	r := Record{
		SessionId: sessionId, ConnectionId: connectionId, Protocol: MongoDB, Command: CommandCommand,
		Verb: name, Bytes: bytes, Outcome: OutcomeOK,
	}
	if errorCode != "" {
		r.Outcome, r.ErrorCode = OutcomeError, errorCode
	}
	return r, nil
}
