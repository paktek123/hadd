// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package queryaudit defines the audit record of one statement of a proxied
// database session, as described in docs/rfc/database-targets.md. It carries
// no statement text, parameter values, rows or server error messages: only the
// verb from a fixed list and the length. Nothing emits it yet.
package queryaudit

import (
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/paktek123/hadd/internal/dbaudit/rediscommand"
)

// Protocols, commands and outcomes of a record.
const (
	Postgres = "postgres"
	MySQL    = "mysql"
	MSSQL    = "mssql"
	Redis    = "redis"

	CommandQuery   = "query"
	CommandPrepare = "prepare"
	CommandExecute = "execute"

	// OutcomeSent marks the record written before a statement is passed to the
	// database. A second record with the result follows.
	OutcomeSent  = "sent"
	OutcomeOK    = "ok"
	OutcomeError = "error"

	verbOther = "other"
)

// ErrInvalid means a record was asked for with a value that is not accepted.
var ErrInvalid = errors.New("query audit record is invalid")

var (
	verbs = map[string]bool{
		"alter": true, "analyze": true, "begin": true, "call": true, "commit": true,
		"copy": true, "create": true, "deallocate": true, "declare": true, "delete": true,
		"describe": true, "do": true, "drop": true, "execute": true, "explain": true,
		"fetch": true, "grant": true, "insert": true, "load": true, "lock": true,
		"merge": true, "prepare": true, "release": true, "rename": true, "replace": true,
		"revoke": true, "rollback": true, "savepoint": true, "select": true, "set": true,
		"show": true, "start": true, "truncate": true, "update": true, "use": true,
		"vacuum": true, "with": true,
	}
	idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// A PostgreSQL SQLSTATE or a MySQL error number.
	codeRe = map[string]*regexp.Regexp{
		Postgres: regexp.MustCompile(`^[0-9A-Z]{5}$`),
		MySQL:    regexp.MustCompile(`^[0-9]{1,5}$`),
		MSSQL:    regexp.MustCompile(`^[0-9]{1,10}$`),
	}
	// The error prefixes of Redis that are recorded. A script or a module can
	// make up others, which are recorded as "other".
	redisCodes = map[string]bool{
		"ERR": true, "WRONGTYPE": true, "NOPERM": true, "NOAUTH": true, "OOM": true,
		"BUSY": true, "BUSYKEY": true, "BUSYGROUP": true, "NOGROUP": true,
		"READONLY": true, "EXECABORT": true, "MASTERDOWN": true, "MOVED": true,
		"ASK": true, "CROSSSLOT": true, "LOADING": true, "MISCONF": true,
		"NOREPLICAS": true, "NOPROTO": true,
	}
)

// Record is the audit record of one statement or protocol command.
type Record struct {
	SessionId    string `json:"session_id"`
	ConnectionId string `json:"connection_id"`
	Protocol     string `json:"protocol"`
	Command      string `json:"command"`
	Verb         string `json:"statement_verb"`
	Bytes        int    `json:"statement_bytes"`
	Outcome      string `json:"outcome"`
	ErrorCode    string `json:"error_code,omitempty"`
	RuleId       string `json:"rule_id,omitempty"`
}

// maxRuleIdLen bounds the rule id of a record.
const maxRuleIdLen = 256

// NewBlocked builds the record of a statement that the guardrails refused. It
// says nothing about the statement. ruleId is empty when no rule decided, as
// for a text that cannot be inspected.
func NewBlocked(sessionId, connectionId, protocol, ruleId string) (Record, error) {
	if !idRe.MatchString(sessionId) || !idRe.MatchString(connectionId) || (codeRe[protocol] == nil && protocol != Redis) ||
		len(ruleId) > maxRuleIdLen || !utf8.ValidString(ruleId) {
		return Record{}, ErrInvalid
	}
	return Record{
		SessionId: sessionId, ConnectionId: connectionId, Protocol: protocol,
		Outcome: OutcomeRefused, RuleId: ruleId,
	}, nil
}

// NewRedisCommand builds the record of one Redis command. name is an audit name of
// rediscommand; arguments are never part of a record. errorCode is the prefix
// of an error reply, or empty.
func NewRedisCommand(sessionId, connectionId, name string, bytes int, errorCode string) (Record, error) {
	if !idRe.MatchString(sessionId) || !idRe.MatchString(connectionId) || !rediscommand.Known(name) || bytes < 0 {
		return Record{}, ErrInvalid
	}
	r := Record{
		SessionId: sessionId, ConnectionId: connectionId, Protocol: Redis, Command: CommandCommand,
		Verb: name, Bytes: bytes, Outcome: OutcomeOK,
	}
	if errorCode != "" {
		if !redisCodes[errorCode] {
			errorCode = verbOther
		}
		r.Outcome, r.ErrorCode = OutcomeError, errorCode
	}
	return r, nil
}

// New builds a record. statement is read for its verb and length and is not
// kept. errorCode is the database error code of a failed statement, or empty on
// success.
func New(sessionId, connectionId, protocol, command, statement, errorCode string) (Record, error) {
	re := codeRe[protocol]
	switch {
	case !idRe.MatchString(sessionId), !idRe.MatchString(connectionId), re == nil,
		command != CommandQuery && command != CommandPrepare && command != CommandExecute,
		errorCode != "" && !re.MatchString(errorCode):
		return Record{}, ErrInvalid
	}
	r := Record{
		SessionId: sessionId, ConnectionId: connectionId, Protocol: protocol, Command: command,
		Verb: verb(protocol, statement), Bytes: len(statement), Outcome: OutcomeOK,
	}
	if errorCode != "" {
		r.Outcome, r.ErrorCode = OutcomeError, errorCode
	}
	return r, nil
}

// verb returns the first keyword of a statement when it is in the list, after
// white space, comments and opening parentheses.
func verb(protocol, s string) string {
	for {
		s = strings.TrimLeft(s, " \t\r\n\f\v(;")
		switch {
		case strings.HasPrefix(s, "--"), protocol == MySQL && strings.HasPrefix(s, "#"):
			_, rest, ok := strings.Cut(s, "\n")
			if !ok {
				return verbOther
			}
			s = rest
		case strings.HasPrefix(s, "/*"):
			// An executable comment of MySQL or MariaDB is run by the server, so
			// what follows it cannot be taken as the statement.
			if protocol == MySQL && (strings.HasPrefix(s, "/*!") || strings.HasPrefix(s, "/*M!") || strings.HasPrefix(s, "/*+")) {
				return verbOther
			}
			_, rest, ok := strings.Cut(s[2:], "*/")
			// PostgreSQL nests comments; do not guess where a nested one ends.
			if !ok || strings.Contains(s[2:len(s)-len(rest)], "/*") {
				return verbOther
			}
			s = rest
		default:
			n := 0
			for n < len(s) && n <= 16 && (s[n]|0x20) >= 'a' && (s[n]|0x20) <= 'z' {
				n++
			}
			w := strings.ToLower(s[:n])
			if protocol == MSSQL && w == "exec" {
				w = "execute"
			}
			if verbs[w] {
				return w
			}
			return verbOther
		}
	}
}
