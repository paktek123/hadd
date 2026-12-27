// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"errors"
	"strings"
)

var pgpassEscaper = strings.NewReplacer(`\`, `\\`, `:`, `\:`)

// pgpassLine returns the password file entry that matches any server and
// carries password. ':' and '\' separate and escape fields in that file. A line
// break would start another entry and a NUL ends the value, and neither can be
// escaped, so such a password is refused. The error never contains it.
func pgpassLine(password string) (string, error) {
	if strings.ContainsAny(password, "\r\n\x00") {
		return "", errors.New("the brokered password contains a line break or NUL, which a PostgreSQL password file cannot hold")
	}
	return "*:*:*:*:" + pgpassEscaper.Replace(password), nil
}
