// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tds

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefused(t *testing.T) {
	for name, message := range map[string]string{
		"short":    "no",
		"too long": strings.Repeat("a", maxRefusal+50),
	} {
		t.Run(name, func(t *testing.T) {
			b := Refused(message)
			require.Equal(t, byte(tokenError), b[0])
			n := int(binary.LittleEndian.Uint16(b[1:3]))
			require.Len(t, b, 3+n+DoneLen)
			body := b[3 : 3+n]
			assert.Equal(t, uint32(refusedNumber), binary.LittleEndian.Uint32(body))
			units := int(binary.LittleEndian.Uint16(body[6:]))
			assert.Equal(t, min(len(message), maxRefusal), units)
			assert.Equal(t, UCS2(message[:units]), body[8:8+2*units])
			done := b[3+n:]
			assert.Equal(t, byte(tokenDone), done[0])
			assert.Equal(t, byte(DoneError), done[1])
		})
	}
}
