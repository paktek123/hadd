// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"bytes"
	"regexp"
)

// ibanRe matches an IBAN written without spaces, or in the printed form of
// groups of four.
var ibanRe = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)\b`)

type ibanDetector struct{}

// IBANDetector finds international bank account numbers, in upper case, that
// pass the ISO 7064 mod 97 check. It is not one of the built-in rules: a rule
// has to select it.
func IBANDetector() Detector { return ibanDetector{} }

func (ibanDetector) Name() string { return string(KindIBAN) }

func (ibanDetector) Find(b []byte) []Span {
	var out []Span
	// Every search starts at the start of b or at a space or the end of a
	// match, so \b means the same in the slice as in b.
	for i := 0; i < len(b); {
		loc := ibanRe.FindIndex(b[i:])
		if loc == nil {
			break
		}
		start, matchEnd := i+loc[0], i+loc[1]
		// The printed form can run into a following upper case word, so
		// trailing groups are dropped until the number checks out.
		end := matchEnd
		for end > start && !validIBAN(b[start:end]) {
			for end--; end > start && b[end] != ' '; end-- {
			}
		}
		if end > start {
			out = append(out, Span{start, end})
			i = end
			continue
		}
		// The candidate is not an IBAN, but one may start in a later group.
		if sp := bytes.IndexByte(b[start:matchEnd], ' '); sp >= 0 {
			i = start + sp
		} else {
			i = matchEnd
		}
	}
	return out
}

func validIBAN(m []byte) bool {
	s := make([]byte, 0, len(m))
	for _, c := range m {
		if c != ' ' {
			s = append(s, c)
		}
	}
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	// The first four characters move to the end; letters count as 10 to 35.
	rem := 0
	for i := range s {
		c := s[(i+4)%len(s)]
		if c >= 'A' {
			rem = (rem*100 + int(c-'A') + 10) % 97
		} else {
			rem = (rem*10 + int(c-'0')) % 97
		}
	}
	return rem == 1
}
