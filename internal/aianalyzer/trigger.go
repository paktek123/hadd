// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"errors"
	"strings"
	"unicode"
)

// ErrInvalidTrigger is returned by NewTrigger for a keyword that is not a word.
var ErrInvalidTrigger = errors.New("aianalyzer: invalid trigger keyword")

// Trigger decides which statements are sent to the classifier. It errs towards
// sending: a keyword matches wherever it appears as a word, so a comment, a
// common table expression or a second statement can not hide an operation. The
// zero value matches every statement.
type Trigger struct {
	words map[string]struct{}
}

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// NewTrigger returns a Trigger for the keywords, such as "delete", "drop" or a
// table name. Matching ignores case. No keywords means every statement matches.
func NewTrigger(keywords []string) (Trigger, error) {
	t := Trigger{words: make(map[string]struct{}, len(keywords))}
	for _, k := range keywords {
		if k == "" || strings.IndexFunc(k, func(r rune) bool { return !isWordRune(r) }) >= 0 {
			return Trigger{}, ErrInvalidTrigger
		}
		t.words[strings.ToLower(k)] = struct{}{}
	}
	return t, nil
}

// Matches reports whether the statement is to be classified.
func (t Trigger) Matches(statement string) bool {
	if len(t.words) == 0 {
		return true
	}
	for _, w := range strings.FieldsFunc(statement, func(r rune) bool { return !isWordRune(r) }) {
		if _, ok := t.words[strings.ToLower(w)]; ok {
			return true
		}
	}
	return false
}
