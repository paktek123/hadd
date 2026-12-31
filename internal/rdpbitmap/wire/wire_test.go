// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package wire

import (
	"bytes"
	"testing"

	"github.com/paktek123/hadd/internal/rdpbitmap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServe(t *testing.T) {
	t.Parallel()
	var in, out bytes.Buffer
	palette := &rdpbitmap.Palette{2: {R: 1, G: 2, B: 3, A: 0xff}}
	require.NoError(t, WriteRequest(&in, rdpbitmap.Bitmap{Width: 1, Height: 1, BitsPerPixel: 8, Data: []byte{2, 0, 0, 0}}, palette))
	require.NoError(t, WriteRequest(&in, rdpbitmap.Bitmap{Width: 1, Height: 1, BitsPerPixel: 16}, nil))
	require.NoError(t, WriteRequest(&in, rdpbitmap.Bitmap{Width: 1, Height: 1, BitsPerPixel: 16, Compressed: true, Data: []byte{0xfd}}, nil))
	require.NoError(t, Serve(&in, &out))
	assert.Equal(t, []byte{
		StatusDecoded, 1, 2, 3, 0xff,
		StatusMalformed,
		StatusDecoded, 0xff, 0xff, 0xff, 0xff,
	}, out.Bytes())
}

func TestWriteRequest_Refused(t *testing.T) {
	t.Parallel()
	for name, b := range map[string]rdpbitmap.Bitmap{
		"no size":        {BitsPerPixel: 16},
		"too large":      {Width: rdpbitmap.MaxPixels, Height: 2, BitsPerPixel: 16},
		"sides overflow": {Width: 1 << 62, Height: 4, BitsPerPixel: 16},
		"depth":          {Width: 1, Height: 1, BitsPerPixel: 256 + 16},
	} {
		var out bytes.Buffer
		assert.ErrorIs(t, WriteRequest(&out, b, nil), ErrRequest, name)
		assert.Zero(t, out.Len(), name)
	}
}

func FuzzServe(f *testing.F) {
	var seed bytes.Buffer
	_ = WriteRequest(&seed, rdpbitmap.Bitmap{Width: 4, Height: 1, BitsPerPixel: 8, Data: []byte{1, 2, 3, 4}}, &rdpbitmap.Palette{})
	f.Add(seed.Bytes())
	f.Fuzz(func(t *testing.T, in []byte) {
		// Large bitmaps are tested by name: they only slow the fuzzing down.
		if len(in) >= headerLen && (in[1] != 0 || in[2] != 0 || in[3] != 0 || in[5] != 0 || in[6] != 0 || in[7] != 0 ||
			in[13] > 1 || in[14] != 0 || in[15] != 0) {
			return
		}
		var out bytes.Buffer
		_ = Serve(bytes.NewReader(in), &out)
	})
}
