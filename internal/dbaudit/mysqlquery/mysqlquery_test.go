// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package mysqlquery

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func packet(seq byte, body string) []byte {
	n := len(body)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, body...)
}

func TestReader(t *testing.T) {
	stream := append(packet(0, "\x03select 1"), packet(0, "\x16delete from t where id=?")...)
	stream = append(stream, packet(0, "\x0e")...)         // ping
	stream = append(stream, packet(2, "\x03file row")...) // not a command
	want := []string{"select 1", "delete from t where id=?"}

	for _, step := range []int{1, 5, len(stream)} {
		var r Reader
		var got []string
		for i := 0; i < len(stream); i += step {
			s, err := r.Feed(stream[i:min(i+step, len(stream))])
			require.NoError(t, err)
			got = append(got, s...)
		}
		assert.Equal(t, want, got, "step %d", step)
	}
}

func TestReaderErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []byte
		want error
	}{
		"empty command": {packet(0, ""), ErrMalformed},
		"too large":     {[]byte{0xff, 0xff, 0xff, 0}, ErrPacketTooLarge},
	} {
		var r Reader
		got, err := r.Feed(append(packet(0, "\x03ok"), tc.in...))
		assert.ErrorIs(t, err, tc.want, name)
		assert.Equal(t, []string{"ok"}, got, name)
		_, err = r.Feed(packet(0, "\x03later"))
		assert.ErrorIs(t, err, tc.want, name)
	}
}
