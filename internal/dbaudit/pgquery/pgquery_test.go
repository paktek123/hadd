// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package pgquery

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func msg(kind byte, body string) []byte {
	b := []byte{kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(len(body)+4))
	return append(b, body...)
}

func TestReader(t *testing.T) {
	stream := append(msg('Q', "select 1\x00"), msg('P', "s1\x00delete from t where id=$1\x00\x00\x00")...)
	stream = append(stream, msg('S', "")...)
	want := []string{"select 1", "delete from t where id=$1"}

	for _, step := range []int{1, 3, len(stream)} {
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
		"short length":   {[]byte{'Q', 0, 0, 0, 3}, ErrMalformed},
		"too large":      {[]byte{'Q', 0xff, 0xff, 0xff, 0xff}, ErrMessageTooLarge},
		"no terminator":  {msg('Q', "select 1"), ErrMalformed},
		"embedded nul":   {msg('Q', "select 1\x00drop table t\x00"), ErrMalformed},
		"parse no query": {msg('P', "s1\x00select"), ErrMalformed},
		"parse no name":  {msg('P', "s1"), ErrMalformed},
	} {
		var r Reader
		got, err := r.Feed(append(msg('Q', "ok\x00"), tc.in...))
		assert.ErrorIs(t, err, tc.want, name)
		assert.Equal(t, []string{"ok"}, got, name)
		_, err = r.Feed(msg('Q', "later\x00"))
		assert.ErrorIs(t, err, tc.want, name)
	}
}
