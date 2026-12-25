// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import "strings"

// trimAuthzInput removes the white space around the value given to
// -authz-token. A token piped on stdin (for example from "jq -r") ends with a
// newline, which is not part of the token and made decoding it fail.
func trimAuthzInput(s string) string { return strings.TrimSpace(s) }
