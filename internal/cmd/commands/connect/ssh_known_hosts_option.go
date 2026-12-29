// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"fmt"
	"strings"
)

// userKnownHostsOption returns the "UserKnownHostsFile=" option for path. ssh
// splits the value on spaces and expands "%" tokens and "${...}" in it, so the
// path is quoted and "%" escaped. A path that can not be written that way, so
// that ssh would read another file, is refused.
func userKnownHostsOption(path string) (string, error) {
	// A backslash before a quote or a backslash is an escape to ssh. A single
	// one elsewhere, as in Windows paths, is read as it is.
	if path == "" || strings.ContainsAny(path, "\"\r\n\x00") || strings.Contains(path, "${") ||
		strings.Contains(path, `\\`) || strings.HasSuffix(path, `\`) {
		return "", fmt.Errorf("the temporary directory path can not be passed to ssh")
	}
	return `UserKnownHostsFile="` + strings.ReplaceAll(path, "%", "%%") + `"`, nil
}
