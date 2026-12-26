// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/paktek123/hadd/internal/masking"
)

// MaxStatementBytes is the longest statement that is prepared for a model.
const MaxStatementBytes = 16 * 1024

var (
	// ErrStatementTooLong is returned instead of cutting a statement short,
	// which would hide its end from the classifier.
	ErrStatementTooLong = errors.New("aianalyzer: statement is too long to classify")
	// ErrStatementEncoding is returned for a statement that is not UTF-8.
	ErrStatementEncoding = errors.New("aianalyzer: statement is not valid UTF-8")
	// ErrStatementAmbiguous is returned when the end of a quoted string can not
	// be told for every dialect, or a private key is incomplete. Guessing could
	// send a secret to the model.
	ErrStatementAmbiguous = errors.New("aianalyzer: statement can not be redacted safely")
)

var (
	// ambiguousRe matches dollar quoting and backslashed quotes, whose meaning
	// depends on the dialect.
	ambiguousRe = regexp.MustCompile(`\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$|\\['"]`)
	// keyBeginRe matches the start of a private key left after redaction.
	keyBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`)
)

// ambiguous reports whether quotes could be paired wrongly. A quote inside a
// comment or a backquoted name would shift every pair after it.
func ambiguous(s string) bool {
	if ambiguousRe.MatchString(s) {
		return true
	}
	if !strings.ContainsAny(s, `'"`) {
		return false
	}
	return strings.Contains(s, "--") || strings.Contains(s, "/*") || strings.ContainsAny(s, "#`")
}

// literalRe matches quoted strings (with doubled or backslashed quotes, and an
// unterminated one up to the end) and numbers that are not part of a name.
var literalRe = regexp.MustCompile(`(?s)'(?:\\.|''|[^'\\])*(?:'|\\?$)|"(?:\\.|""|[^"\\])*(?:"|\\?$)|\b0[xX][0-9A-Fa-f]+\b|\b0[bB][01]+\b|\b[0-9]+(?:\.[0-9]+)?\b`)

// Redact returns the statement as it may be sent to a model: known secrets and
// personal data are replaced first, then every quoted string and number.
// Errors never contain the statement.
//
// Redaction is best effort: an unquoted secret of no known shape is not found.
func Redact(statement string) (string, error) {
	if len(statement) > MaxStatementBytes {
		return "", ErrStatementTooLong
	}
	if !utf8.ValidString(statement) {
		return "", ErrStatementEncoding
	}
	if ambiguous(statement) {
		return "", ErrStatementAmbiguous
	}
	b := []byte(statement)
	var spans []masking.Span
	for _, d := range masking.DefaultDetectors() {
		spans = append(spans, d.Find(b)...)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })
	var out strings.Builder
	end := 0
	for i := 0; i < len(spans); {
		s := spans[i]
		for i++; i < len(spans) && spans[i].Start <= s.End; i++ {
			s.End = max(s.End, spans[i].End)
		}
		out.Write(b[end:s.Start])
		out.WriteByte('?')
		end = s.End
	}
	out.Write(b[end:])
	if keyBeginRe.MatchString(out.String()) {
		return "", ErrStatementAmbiguous
	}
	return literalRe.ReplaceAllString(out.String(), "?"), nil
}
