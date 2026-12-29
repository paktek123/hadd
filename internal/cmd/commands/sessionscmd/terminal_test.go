// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionscmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerminalFilter(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"text":                {"ls -l\r\n\ttotal 0\b", "ls -l\r\n\ttotal 0\b"},
		"non ascii":           {"é © 漢 \u00a0 😀 �", "é © 漢 \u00a0 😀 �"},
		"colors and movement": {"\x1b[1;38:2:1:2:3mred\x1b[0m\x1b[2J\x1b[10;4H\x1b[K\x1b[1;24r\x1b[s\x1b[u", "\x1b[1;38:2:1:2:3mred\x1b[0m\x1b[2J\x1b[10;4H\x1b[K\x1b[1;24r\x1b[s\x1b[u"},
		"display modes":       {"\x1b[?1049h\x1b[?25l\x1b[?7;12h", "\x1b[?1049h\x1b[?25l\x1b[?7;12h"},
		"short sequences":     {"\x1b7\x1b8\x1b(B\x1b)0\x1bD\x1bE\x1bM\x0e\x0f", "\x1b7\x1b8\x1b(B\x1b)0\x1bD\x1bE\x1bM\x0e\x0f"},

		"title":               {"a\x1b]0;owned\x07b", "ab"},
		"clipboard":           {"a\x1b]52;c;cm0gLXJm\x1b\\b", "ab"},
		"screen window title": {"a\x1bkowned\x1b\\b", "ab"},
		"device control":      {"a\x1bPq#0\x1b\\b", "ab"},
		"application command": {"a\x1b_x\x1b\\b\x1b^y\x07c\x1bXz\x07d", "abcd"},

		"raw eight bit controls": {"a\x9b6nb\x9d0;t\x07c\x90q\x9cd", "a6nb0;tcqd"},
		"encoded eight bit":      {"a\u009d0;t\x07b\u009b6nc\u0085d", "a0;tb6ncd"},
		"leaving utf-8":          {"a\x1b%@\x9d0;title\x07b", "a0;titleb"},
		"broken characters":      {"a\xc3b\xe6\xbcc\xc0\xafd\xed\xa0\x80e\xf5f\x80g\xff", "abcdefg"},

		"cursor report":        {"a\x1b[6nb\x1b[cc\x1b[>cd\x1b[21te\x1b[1x", "abcde"},
		"mode request":         {"a\x1b[?1$pb\x1b[4$pc", "abc"},
		"version and keyboard": {"a\x1b[>qb\x1b[?uc\x1b[?2;1;0Sd\x1b[1;1;1;1;1*ye", "abcde"},
		"mouse and focus":      {"a\x1b[?1003hb\x1b[?1006hc\x1b[?1004hd\x1b[?25;1003he\x1b[1;2;3;4;5Tf", "abcdef"},
		"keyboard protocol":    {"a\x1b[>1ub\x1b[=1uc\x1b[>4;2md\x1b[?2004he\x1b[?1hf\x1b=g\x1b>h", "abcdefgh"},
		"media copy":           {"a\x1b[ib\x1b[5ic\x1b[?5id", "abcd"},
		"scrollback erase":     {"a\x1b[3Jb\x1b[?3Jc", "abc"},
		"identify and reset":   {"a\x1bZb\x1bcc\x05d\x07e\x7ff\x1b#8g", "abcdefg"},
		"other controls":       {"a\x00\x01\x0b\x0c\x11\x13b", "ab"},

		"empty parameters":     {"a\x1b[1;;;;Tb\x1b[;3Jc\x1b[2;3Kd", "abcd"},
		"unclosed string":      {"a\x1bkrm -rf\r\nb\x1b]0;x\nc", "a\r\nb\nc"},
		"signed parameters":    {"a\x1b[-1mb\x1b[+1Jc", "abc"},
		"string then sequence": {"\x1b]0;t\x1b[6nz", "z"},
		"cancelled":            {"a\x1b[12\x18b\x1b\x1a[6nc", "ab[6nc"},
		"control inside":       {"a\x1b[1\nmb", "a\nmb"},
		"restarted":            {"a\x1b[1\x1b[31mb", "a\x1b[31mb"},
		"endless parameters":   {"a\x1b[" + strings.Repeat("1", 200) + "mb", "ab"},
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

// Watching leaves the terminal as it found it.
func TestTerminalFilter_Restore(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                   "",
		"\x1b[31m":                "\x1b[m",
		"\x1b[?1049h\x1b[?25l":    "\x1b[?1049l\x1b[?25h",
		"\x1b[?47h\x1b[?47l":      "",
		"\x1b[?7l\x1b[1;5r\x1b(0": "\x1b7\x1b[r\x1b8\x0f\x1b(B\x1b)B\x1b[?7h",
		"\x1b[?25l\x1b[?25h":      "",
	} {
		var out bytes.Buffer
		f := &terminalFilter{w: &out}
		_, err := f.Write([]byte(in))
		require.NoError(t, err)
		out.Reset()
		require.NoError(t, f.restore())
		assert.Equal(t, want, out.String(), "%q", in)
	}
}
