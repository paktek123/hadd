// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tlstrust

import "strings"

// ContainsPrivateKey reports whether s holds the marker of a PEM, OpenSSH or
// PGP private key block, as a combined certificate and key file does. A file of
// certificates never contains it: base64 has no spaces.
func ContainsPrivateKey(s string) bool {
	return strings.Contains(strings.ToUpper(s), "PRIVATE KEY")
}
