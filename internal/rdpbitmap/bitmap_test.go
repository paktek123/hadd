// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rdpbitmap

import (
	"image/color"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sent returns the 8 bit pixels of data in the order sent.
func sent(t *testing.T, width, height int, data ...byte) []uint32 {
	t.Helper()
	out, err := decodeInterleaved(width, height, 8, data)
	require.NoError(t, err)
	return out
}

func repeat(n int, v ...uint32) []uint32 { return slices.Repeat(v, n) }

func TestInterleaved_Orders(t *testing.T) {
	t.Parallel()
	// A first line of 1 2 3 4, as a colour image.
	first := []byte{0x84, 1, 2, 3, 4}
	above := []uint32{1, 2, 3, 4}
	for name, tc := range map[string]struct {
		second []byte
		want   []uint32
	}{
		"background":           {[]byte{0x04}, above},
		"foreground is white":  {[]byte{0x24}, []uint32{0xfe, 0xfd, 0xfc, 0xfb}},
		"set foreground":       {[]byte{0xc0 | 4, 0, 0, 0}, nil},
		"mega foreground":      {[]byte{0xf1, 4, 0}, []uint32{0xfe, 0xfd, 0xfc, 0xfb}},
		"mega set foreground":  {[]byte{0xf6, 4, 0, 0x10}, []uint32{0x11, 0x12, 0x13, 0x14}},
		"colour":               {[]byte{0x64, 9}, repeat(4, 9)},
		"mega colour":          {[]byte{0xf3, 4, 0, 9}, repeat(4, 9)},
		"mega colour image":    {[]byte{0xf4, 4, 0, 5, 6, 7, 8}, []uint32{5, 6, 7, 8}},
		"dithered":             {[]byte{0xf8, 2, 0, 7, 8}, []uint32{7, 8, 7, 8}},
		"white and black":      {[]byte{0xfd, 0xfe, 0xfd, 0xfe}, []uint32{0xff, 0, 0xff, 0}},
		"two background runs":  {[]byte{0x02, 0x02}, []uint32{1, 2, 3 ^ 0xff, 4}},
		"mega two backgrounds": {[]byte{0xf0, 2, 0, 0xf0, 2, 0}, []uint32{1, 2, 3 ^ 0xff, 4}},
		"image":                {[]byte{0x40, 3, 0x05}, []uint32{1 ^ 0xff, 2, 3 ^ 0xff, 4}},
		"set foreground image": {[]byte{0xd0, 3, 0x10, 0x0a}, []uint32{1, 0x12, 3, 0x14}},
	} {
		if tc.want == nil {
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := sent(t, 4, 2, append(slices.Clone(first), tc.second...)...)
			assert.Equal(t, append(slices.Clone(above), tc.want...), got)
		})
	}
}

func TestInterleaved_FirstLineAndLongRuns(t *testing.T) {
	t.Parallel()
	// The special images and a set foreground image on the first line, where
	// the background is black.
	assert.Equal(t, []uint32{0xff, 0xff, 0, 0, 0, 0, 0, 0}, sent(t, 8, 1, 0xf9))
	assert.Equal(t, []uint32{0xff, 0, 0xff, 0, 0, 0, 0, 0}, sent(t, 8, 1, 0xfa))
	assert.Equal(t, []uint32{7, 0, 7, 0, 0, 0, 0, 0}, sent(t, 8, 1, 0xd1, 7, 0x05))
	assert.Equal(t, repeat(8, 0xff), sent(t, 8, 1, 0xf2, 8, 0, 0xff))
	assert.Equal(t, repeat(8, 7), sent(t, 8, 1, 0xf7, 8, 0, 7, 0xff))
	// Extended run lengths: regular adds 32, lite adds 16, an image adds 1.
	assert.Equal(t, repeat(33, 9), sent(t, 33, 1, 0x60, 1, 9))
	assert.Equal(t, repeat(17, 9), sent(t, 17, 1, 0xc0, 1, 9))
	assert.Equal(t, repeat(9, 0xff), sent(t, 9, 1, 0x40, 8, 0xff, 0x01))
	assert.Equal(t, repeat(20, 7, 8), sent(t, 40, 1, 0xe0, 4, 7, 8))
	// The foreground pixel is not inserted between the first line and the next.
	assert.Equal(t, repeat(8, 0), sent(t, 4, 2, 0x04, 0x04))
}

func TestDecode_Colours(t *testing.T) {
	t.Parallel()
	palette := &Palette{2: {R: 1, G: 2, B: 3}}
	for name, tc := range map[string]struct {
		bpp  int
		data []byte
		want color.RGBA
	}{
		"8":  {8, []byte{2, 0, 0, 0}, color.RGBA{1, 2, 3, 0xff}},
		"15": {15, []byte{0x1f, 0x7c, 0, 0}, color.RGBA{0xff, 0, 0xff, 0xff}},
		"16": {16, []byte{0xe0, 0x07, 0, 0}, color.RGBA{0, 0xff, 0, 0xff}},
		"24": {24, []byte{3, 2, 1, 0}, color.RGBA{1, 2, 3, 0xff}},
		"32": {32, []byte{3, 2, 1, 0}, color.RGBA{1, 2, 3, 0xff}},
	} {
		img, err := Decode(Bitmap{Width: 1, Height: 1, BitsPerPixel: tc.bpp, Data: tc.data}, palette)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, img.RGBAAt(0, 0), name)
	}
	// Compressed pixels of two and three bytes.
	img, err := Decode(Bitmap{Width: 1, Height: 1, BitsPerPixel: 24, Compressed: true, Data: []byte{0x61, 3, 2, 1}}, nil)
	require.NoError(t, err)
	assert.Equal(t, color.RGBA{1, 2, 3, 0xff}, img.RGBAAt(0, 0))
	img, err = Decode(Bitmap{Width: 1, Height: 1, BitsPerPixel: 16, Compressed: true, Data: []byte{0xfd}}, nil)
	require.NoError(t, err)
	assert.Equal(t, color.RGBA{0xff, 0xff, 0xff, 0xff}, img.RGBAAt(0, 0))
}

func TestDecode_BottomUp(t *testing.T) {
	t.Parallel()
	img, err := Decode(Bitmap{Width: 1, Height: 2, BitsPerPixel: 24, Data: []byte{1, 1, 1, 0, 2, 2, 2, 0}}, nil)
	require.NoError(t, err)
	assert.Equal(t, color.RGBA{2, 2, 2, 0xff}, img.RGBAAt(0, 0))
	assert.Equal(t, color.RGBA{1, 1, 1, 0xff}, img.RGBAAt(0, 1))
}

// The encoded plane and its values are the example of MS-RDPEGDI 3.1.9.2.3.
var (
	examplePlane = []byte{
		0x13, 0xff, 0x20, 0xfe, 0xfd, 0x60, 0x01, 0x7d, 0xf5, 0xc2, 0x9a, 0x38,
		0x60, 0x01, 0x67, 0x8b, 0xa3, 0x78, 0xaf,
	}
	exampleValues = []byte{
		255, 255, 255, 255, 254, 253,
		254, 192, 132, 96, 75, 25,
		253, 140, 62, 14, 135, 193,
	}
)

func TestPlanar(t *testing.T) {
	t.Parallel()
	plane := make([]byte, len(exampleValues))
	rest, err := decodePlane(plane, 6, append(slices.Clone(examplePlane), 0xaa))
	require.NoError(t, err)
	assert.Equal(t, []byte{0xaa}, rest)
	assert.Equal(t, exampleValues, plane)

	zero := []byte{0x06, 0x06, 0x06}
	for name, data := range map[string][]byte{
		"rle":            slices.Concat([]byte{planesRLE | noAlphaPlane}, examplePlane, zero, examplePlane),
		"rle with alpha": slices.Concat([]byte{planesRLE}, zero, examplePlane, zero, examplePlane),
		"raw":            slices.Concat([]byte{noAlphaPlane}, exampleValues, make([]byte, 18), exampleValues),
		"raw padded":     slices.Concat([]byte{0}, make([]byte, 18), exampleValues, make([]byte, 18), exampleValues, []byte{0}),
	} {
		img, err := Decode(Bitmap{Width: 6, Height: 3, BitsPerPixel: 32, Compressed: true, Data: data}, nil)
		require.NoError(t, err, name)
		// The first row sent is the bottom one.
		assert.Equal(t, color.RGBA{254, 0, 254, 0xff}, img.RGBAAt(4, 2), name)
		assert.Equal(t, color.RGBA{193, 0, 193, 0xff}, img.RGBAAt(5, 0), name)
	}
}

func TestPlanar_LongRuns(t *testing.T) {
	t.Parallel()
	for control, n := range map[byte]int{0x01: 16, 0xf1: 31, 0x02: 32, 0xf2: 47} {
		plane := make([]byte, n)
		rest, err := decodePlane(plane, n, []byte{control})
		require.NoError(t, err)
		assert.Empty(t, rest)
		assert.Equal(t, make([]byte, n), plane)
	}
}

func TestDecode_Refused(t *testing.T) {
	t.Parallel()
	rle := func(w, h int, data ...byte) Bitmap {
		return Bitmap{Width: w, Height: h, BitsPerPixel: 16, Compressed: true, Data: data}
	}
	planar := func(data ...byte) Bitmap {
		return Bitmap{Width: 2, Height: 1, BitsPerPixel: 32, Compressed: true, Data: data}
	}
	for name, b := range map[string]Bitmap{
		"no width":             rle(0, 1),
		"negative height":      rle(1, -1),
		"too large":            rle(4096, 4097),
		"sides overflow":       rle(1<<62, 4),
		"unknown depth":        {Width: 1, Height: 1, BitsPerPixel: 4, Data: make([]byte, 4)},
		"no palette":           {Width: 1, Height: 1, BitsPerPixel: 8, Data: make([]byte, 4)},
		"uncompressed short":   {Width: 1, Height: 1, BitsPerPixel: 16, Data: make([]byte, 3)},
		"uncompressed long":    {Width: 1, Height: 1, BitsPerPixel: 16, Data: make([]byte, 5)},
		"rle empty":            rle(1, 1),
		"rle too few pixels":   rle(2, 1, 0xfd),
		"rle too many pixels":  rle(1, 1, 0xfd, 0xfd),
		"rle long run":         rle(2, 1, 0xf3, 0xff, 0xff, 0, 0),
		"rle cut in header":    rle(64, 1, 0xf3, 1),
		"rle cut in pixel":     rle(1, 1, 0x61, 0),
		"rle cut in image":     rle(8, 1, 0x41),
		"rle cut in raw":       rle(2, 1, 0x82, 0, 0, 0),
		"rle unknown order":    rle(1, 1, 0xff),
		"rle unknown regular":  rle(1, 1, 0xa1),
		"rle empty background": rle(2, 1, 0x01, 0xf0, 0, 0),
		"planar empty":         planar(),
		"planar colour loss":   planar(1, 0, 0, 0, 0, 0, 0),
		"planar subsampling":   planar(chromaSubsampling|noAlphaPlane, 0, 0, 0, 0, 0, 0),
		"planar raw short":     planar(noAlphaPlane, 0, 0, 0, 0, 0),
		"planar raw long":      planar(noAlphaPlane, 0, 0, 0, 0, 0, 0, 0, 0),
		"planar zero control":  planar(planesRLE|noAlphaPlane, 0),
		"planar run too long":  planar(planesRLE|noAlphaPlane, 0x03),
		"planar raw cut":       planar(planesRLE|noAlphaPlane, 0x20, 1),
		"planar missing plane": planar(planesRLE|noAlphaPlane, 0x20, 1, 1, 0x20, 1, 1),
		"planar trailing":      planar(planesRLE|noAlphaPlane, 0x20, 1, 1, 0x20, 1, 1, 0x20, 1, 1, 0),
	} {
		_, err := Decode(b, nil)
		assert.ErrorIs(t, err, ErrMalformed, name)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(uint8(2), uint8(4), uint8(2), true, []byte{0x84, 1, 0, 2, 0, 3, 0, 4, 0, 0x04})
	f.Add(uint8(3), uint8(4), uint8(2), true, []byte{0xd0, 7, 1, 2, 3, 0xaa, 0xf9, 0xfa})
	f.Add(uint8(4), uint8(6), uint8(3), true, slices.Concat([]byte{planesRLE | noAlphaPlane}, examplePlane, examplePlane, examplePlane))
	f.Add(uint8(0), uint8(1), uint8(1), false, []byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, depth, width, height uint8, compressed bool, data []byte) {
		bpp := []int{8, 15, 16, 24, 32}[depth%5]
		img, err := Decode(Bitmap{Width: int(width), Height: int(height), BitsPerPixel: bpp, Compressed: compressed, Data: data}, &Palette{})
		if err != nil {
			assert.Nil(t, img)
			return
		}
		assert.Equal(t, int(width)*int(height)*4, len(img.Pix))
	})
}
