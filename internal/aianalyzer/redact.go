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
)

// literalRe matches quoted strings (with doubled or backslashed quotes, and an
// unterminated one up to the end) and numbers that are not part of a name.
var literalRe = regexp.MustCompile(`(?s)'(?:\\.|''|[^'\\])*(?:'|\\?$)|"(?:\\.|""|[^"\\])*(?:"|\\?$)|\b[0-9]+(?:\.[0-9]+)?\b`)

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
	return literalRe.ReplaceAllString(out.String(), "?"), nil
}
