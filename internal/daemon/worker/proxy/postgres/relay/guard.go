// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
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
func (t *tracker) inspect(ctx context.Context, statement []byte, prepared bool) error {
	if t.cfg.Check == nil {
		return nil
	}
	if refusal, stop := t.cfg.Check(ctx, statement, prepared); stop {
		return blocked{refusal}
	}
	t.discarded(statement)
	return nil
}

var (
	// The name a DEALLOCATE names, or the start of a comment before it.
	deallocateRe = regexp.MustCompile(`(?i)\bdeallocate\s+(?:prepare\s+)?("(?:[^"]|"")*"|[\pL_][\pL\pN_$]*|/\*|--)`)
	discardAllRe = regexp.MustCompile(`(?i)\bdiscard\s+all\b`)
)

// discarded forgets the inspected statements that statement discards, so that
// their names must be inspected again. It reads the text as the client wrote
// it, and forgets every name where it cannot tell which one is meant. What
// stored code or SQL built at run time discards is not seen, and what it
// prepares under such a name is not inspected, as for any statement of stored
// code.
func (t *tracker) discarded(statement []byte) {
	if t.cfg.Check == nil {
		return
	}
	var names []string
	all := discardAllRe.Match(statement)
	for _, m := range deallocateRe.FindAllSubmatch(statement, -1) {
		switch name := string(m[1]); {
		case name == "/*", name == "--", strings.EqualFold(name, "all"):
			all = true
		case name[0] == '"':
			names = append(names, strings.ReplaceAll(name[1:len(name)-1], `""`, `"`))
		default:
			// PostgreSQL folds a name that is not quoted to lower case.
			names = append(names, strings.ToLower(name))
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if all {
		clear(t.checked)
	}
	for _, n := range names {
		delete(t.checked, n)
	}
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
