// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeChunks(t *testing.T, in string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	r, err := New(&out)
	require.NoError(t, err)
	for i := 0; i < len(in); i += 1024 {
		if _, err := r.Write([]byte(in[i:min(i+1024, len(in))])); err != nil {
			return out.String(), err
		}
	}
	err = r.Close()
	return out.String(), err
}

func TestLongJWTDoesNotPassThrough(t *testing.T) {
	long := "eyJhbGciOiJIUzI1NiJ9.eyJ" + strings.Repeat("A", 6000) + ".sig12345"
	out, err := writeChunks(t, long)
	assert.ErrorIs(t, err, ErrBufferLimit)
	assert.NotContains(t, out, "AAAA")

	// Long base64 that is not a token still passes.
	blob := "eyJ" + strings.Repeat("A", 6000) + "\n"
	out, err = writeChunks(t, blob)
	require.NoError(t, err)
	assert.Equal(t, blob, out)
}

// However the stream is cut, an unfinished token is masked at Close and counted
// as a jwt.
func TestUnterminatedJWTAtClose(t *testing.T) {
	head := "eyJhbGciOiJIUzI1NiJ9."
	for _, tail := range []string{"", "e", "ey", "eyJ", "eyJzdWIiOiIxIn0"} {
		for cut := 0; cut <= len(tail); cut++ {
			var out bytes.Buffer
			counts := map[string]int{}
			r, err := New(&out, WithOnRedact(func(d string, n int) { counts[d] += n }))
			require.NoError(t, err)
			_, err = r.Write([]byte("x " + head + tail[:cut]))
			require.NoError(t, err)
			_, err = r.Write([]byte(tail[cut:]))
			require.NoError(t, err)
			require.NoError(t, r.Close())
			assert.NotContains(t, out.String(), head, "%q cut %d", tail, cut)
			assert.Equal(t, map[string]int{"jwt": 1}, counts, "%q cut %d", tail, cut)
		}
	}
}
