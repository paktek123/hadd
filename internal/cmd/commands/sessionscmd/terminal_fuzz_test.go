// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionscmd

import (
	"bytes"
	"regexp"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// whatever is allowed to reach the watcher's terminal.
var allowedOutput = regexp.MustCompile("^(?:" +
	"[\\x08\\t\\n\\r\\x0e\\x0f\\x20-\\x7e]|[\\x{a0}-\\x{10ffff}]|" +
	"\\x1b[78DEM]|\\x1b[()][B0]|" +
	"\\x1b\\[\\?(?:0*(?:7|12|25|47|1047|1048|1049)[;:]*)+[hl]|" +
	"\\x1b\\[[0-9;:]*[ABCDEFGHILMPSXZ@abdef`mr]|" +
	"\\x1b\\[[0-9]*[JKT]|" +
	"\\x1b\\[[su]" +
	")*$")

func FuzzTerminalFilter(f *testing.F) {
	for _, seed := range []string{"\x1b]0;t\x07", "\x1b[?1003h", "\x1b%@\x9d0;t\x07", "\x1b[1$p", "\x1b[1;38:5:1mx", "é\xc2\x9b6n"} {
		f.Add([]byte(seed), 3)
	}
	f.Fuzz(func(t *testing.T, in []byte, split int) {
		var whole, pieces bytes.Buffer
		a, b := &terminalFilter{w: &whole}, &terminalFilter{w: &pieces}
		_, err := a.Write(in)
		require.NoError(t, err)
		n := max(0, min(split, len(in)))
		_, err = b.Write(in[:n])
		require.NoError(t, err)
		_, err = b.Write(in[n:])
		require.NoError(t, err)
		require.Equal(t, whole.String(), pieces.String())
		require.True(t, utf8.Valid(whole.Bytes()))
		assert.Regexp(t, allowedOutput, whole.String())
	})
}
