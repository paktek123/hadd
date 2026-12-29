// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/go-secure-stdlib/parseutil"
)

// hostKeyFlagValues turns the values of a repeated host key policy flag into
// the list of keys to send. A value is one key in authorized_keys format, or a
// "file://" or "env://" reference holding one key per line. A single "null"
// returns clear. An empty result is an error, so that an empty file can not
// clear a policy.
func hostKeyFlagValues(values []string) (keys []string, clear bool, _ error) {
	if len(values) == 1 && values[0] == "null" {
		return nil, true, nil
	}
	for _, v := range values {
		if v == "null" {
			return nil, false, errors.New(`"null" can not be combined with keys`)
		}
		content, err := parseutil.ParsePath(v)
		if err != nil && !errors.Is(err, parseutil.ErrNotAUrl) {
			return nil, false, fmt.Errorf("reading %q: %w", v, err)
		}
		n := len(keys)
		for line := range strings.Lines(content) {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				keys = append(keys, line)
			}
		}
		if len(keys) == n {
			return nil, false, errors.New("a host key value holds no key")
		}
	}
	return keys, false, nil
}
