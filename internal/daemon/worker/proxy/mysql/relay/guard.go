// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"fmt"
)

// ErrBlocked means a guardrail rule, or the lack of an inspection, stopped a
// statement and ended the connection.
var ErrBlocked = fmt.Errorf("%w: a statement was blocked", ErrRefused)

// maxRefusal bounds the message a client is given.
const maxRefusal = 1024

// inspect returns an error, after telling the client, when statement may not be
// sent.
func (s *session) inspect(ctx context.Context, statement []byte, prepared bool) error {
	if s.cfg.Check == nil {
		return nil
	}
	if refusal, blocked := s.cfg.Check(ctx, statement, prepared); blocked {
		return s.refuse(refusal)
	}
	return nil
}

// refuseUninspected refuses the execution of a statement that was not
// inspected.
func (s *session) refuseUninspected(ctx context.Context) error {
	if s.cfg.Uninspected != nil {
		s.cfg.Uninspected(ctx)
	}
	return s.refuse("the prepared statement was not inspected")
}

// refuse answers the command with an error and ends the connection.
func (s *session) refuse(message string) error {
	// ER_SPECIFIC_ACCESS_DENIED_ERROR with its SQLSTATE.
	payload := append([]byte{0xff, 0xcb, 0x04}, "#42000"...)
	payload = append(payload, message[:min(len(message), maxRefusal)]...)
	n := len(payload)
	_, _ = s.client.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 1}, payload...))
	return ErrBlocked
}
