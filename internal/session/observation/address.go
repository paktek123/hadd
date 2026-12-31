// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observation

import (
	"net"
	"strconv"
	"strings"
)

// maxAddressLen is the longest address of a browser listener that is accepted.
const maxAddressLen = 260

// ValidWebAddress says whether s is an address that a web page can put in the
// URL of a worker: a host name or IP address and a port, with nothing else.
func ValidWebAddress(s string) bool {
	if len(s) > maxAddressLen {
		return false
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return false
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return false
	}
	if strings.Contains(host, ":") {
		return net.ParseIP(host) != nil
	}
	return strings.IndexFunc(host, func(r rune) bool {
		return !(r == '.' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}) < 0
}
