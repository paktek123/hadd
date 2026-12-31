// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import "bytes"

// MaxStatementLen is the longest database statement that is evaluated
// (docs/rfc/database-guardrails.md). Longer statements are blocked.
const MaxStatementLen = 64 * 1024

// EvaluateStatement is Evaluate for the text of a database statement: it may be
// up to MaxStatementLen long, and may end its lines with CRLF, which is matched
// as a line feed. A carriage return anywhere else is still refused.
func (c *Compiled) EvaluateStatement(raw []byte) Decision {
	if c != nil && len(raw) > MaxStatementLen {
		return c.block("")
	}
	return c.evaluate(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), MaxStatementLen)
}
