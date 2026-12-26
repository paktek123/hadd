// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"errors"
	"strings"
	"unicode"
)

// cqlshStrips reports whether the INI reader of cqlsh removes r from either end
// of a value. It also treats the ASCII separators 0x1c to 0x1f as white space.
func cqlshStrips(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

// checkCqlshPassword refuses a password that the credentials file of cqlsh
// cannot carry unchanged. The file has no quoting or escapes. The error never
// contains the password.
func checkCqlshPassword(password string) error {
	switch {
	case strings.ContainsAny(password, "\r\n\x00"):
		return errors.New("the brokered password contains a line break or NUL, which a cqlsh credentials file cannot hold")
	case strings.TrimFunc(password, cqlshStrips) != password:
		return errors.New("the brokered password starts or ends with white space, which a cqlsh credentials file cannot hold")
	}
	return nil
}
