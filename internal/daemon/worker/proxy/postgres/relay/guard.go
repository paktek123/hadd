// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// ErrBlocked means a guardrail rule, or the lack of an inspection, stopped a
// statement and ended the connection.
var ErrBlocked = fmt.Errorf("%w: a statement was blocked", ErrRefused)

// refusalTimeout bounds how long a client has to take what is left for it
// before the connection is closed.
const refusalTimeout = 5 * time.Second

// blocked carries what the client is told. Its error text does not.
type blocked struct{ refusal string }

func (blocked) Error() string { return ErrBlocked.Error() }
func (blocked) Unwrap() error { return ErrBlocked }

// inspect returns an error when statement may not be sent.
func (t *tracker) inspect(ctx context.Context, statement []byte) error {
	if t.cfg.Check == nil {
		return nil
	}
	if refusal, stop := t.cfg.Check(ctx, statement); stop {
		return blocked{refusal}
	}
	return nil
}

// Statements bound by a client must have been inspected on this connection.
func (t *tracker) inspected(name string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ok {
		t.checked[name] = true
		return
	}
	delete(t.checked, name)
}

func (t *tracker) wasInspected(name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.checked[name]
}

// refuse tells the client why its connection ends.
func refuse(w io.Writer, message string) {
	b, err := (&pgproto3.ErrorResponse{
		Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: "42501", Message: message,
	}).Encode(nil)
	if err == nil {
		_, _ = w.Write(b)
	}
}
