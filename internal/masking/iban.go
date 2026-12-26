// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import "regexp"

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
	for _, loc := range ibanRe.FindAllIndex(b, -1) {
		// The printed form can run into a following upper case word, so
		// trailing groups are dropped until the number checks out.
		for end := loc[1]; end > loc[0]; {
			if validIBAN(b[loc[0]:end]) {
				out = append(out, Span{loc[0], end})
				break
			}
			for end--; end > loc[0] && b[end] != ' '; end-- {
			}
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
