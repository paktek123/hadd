// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"errors"
	"strings"
)

var mysqlValueEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// mysqlOptionFile returns a client option file that carries password. The value
// is quoted, so '#' does not start a comment and outer white space is kept, and
// backslashes and double quotes are escaped. A line break would start another
// option and a NUL ends the value, so such a password is refused. The error
// never contains it.
func mysqlOptionFile(password string) (string, error) {
	if strings.ContainsAny(password, "\r\n\x00") {
		return "", errors.New("the brokered password contains a line break or NUL, which a MySQL option file cannot hold")
	}
	return "[client]\npassword=\"" + mysqlValueEscaper.Replace(password) + "\"", nil
}
