// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionscmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerminalFilter(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"text":                 {"ls -l\r\n\ttotal 0\b", "ls -l\r\n\ttotal 0\b"},
		"non ascii":            {"é © 漢 \u00a0", "é © 漢 \u00a0"},
		"colors and movement":  {"\x1b[1;31mred\x1b[0m\x1b[2J\x1b[10;4H\x1b[?1049h", "\x1b[1;31mred\x1b[0m\x1b[2J\x1b[10;4H\x1b[?1049h"},
		"short sequences":      {"\x1b7\x1b8\x1b(B\x1bM", "\x1b7\x1b8\x1b(B\x1bM"},
		"title":                {"a\x1b]0;owned\x07b", "ab"},
		"clipboard":            {"a\x1b]52;c;cm0gLXJm\x1b\\b", "ab"},
		"device control":       {"a\x1bPq#0\x1b\\b", "ab"},
		"application command":  {"a\x1b_x\x1b\\b\x1b^y\x07c\x1bXz\x07d", "abcd"},
		"cursor report":        {"a\x1b[6nb\x1b[>cc\x1b[21td\x1b[1x", "abcd"},
		"identify":             {"a\x1bZb\x1bcc\x05d", "abcd"},
		"eight bit controls":   {"a\u009d0;owned\x07b\u009b6nc\u0085d", "abcd"},
		"string then sequence": {"\x1b]0;t\x1b[6nz", "z"},
		"cut short":            {"a\x1b[12\x00b", "ab"},
		"endless parameters":   {"\x1b[" + string(bytes.Repeat([]byte("1"), 200)) + "m", string(bytes.Repeat([]byte("1"), 200-maxSequence+1)) + "m"},
	} {
		t.Run(name, func(t *testing.T) {
			// Sequences arrive split anywhere.
			for _, size := range []int{1, 3, len(tc.in)} {
				var out bytes.Buffer
				f := &terminalFilter{w: &out}
				for rest := []byte(tc.in); len(rest) > 0; {
					n := min(size, len(rest))
					written, err := f.Write(rest[:n])
					require.NoError(t, err)
					require.Equal(t, n, written)
					rest = rest[n:]
				}
				assert.Equal(t, tc.want, out.String(), "in pieces of %d", size)
			}
		})
	}
}
