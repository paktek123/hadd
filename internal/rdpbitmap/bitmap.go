// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package rdpbitmap decodes the bitmaps of RDP bitmap updates: uncompressed,
// Interleaved RLE (MS-RDPBCGR 3.1.9) and RDP 6.0 planar (MS-RDPEGDI 3.1.9),
// written from Microsoft's Open Specifications. It exists to play recordings
// back, whose content is untrusted: anything it does not understand is an
// error, and it allocates no more than MaxPixels of image.
package rdpbitmap

import (
	"errors"
	"image"
	"image/color"
)

// MaxPixels is the largest bitmap Decode accepts.
const MaxPixels = 4096 * 4096

// ErrMalformed means a bitmap did not follow the specification, or used a part
// of it that is not supported. It carries no content of the bitmap.
var ErrMalformed = errors.New("malformed or unsupported rdp bitmap")

// Palette is the colours of 8 bit per pixel bitmaps.
type Palette [256]color.RGBA

// Bitmap is the pixel data of one rectangle of a bitmap update.
type Bitmap struct {
	Width, Height int
	// BitsPerPixel is 8, 15, 16, 24 or 32.
	BitsPerPixel int
	// Compressed bitmaps of 32 bits per pixel are RDP 6.0 planar, others are
	// Interleaved RLE.
	Compressed bool
	// Data is the bitmap data, without a compressed data header.
	Data []byte
}

// Decode returns the image of b, fully opaque. palette is needed for 8 bits per
// pixel only.
func Decode(b Bitmap, palette *Palette) (*image.RGBA, error) {
	// The sides are limited first, so that their product can not overflow.
	if b.Width <= 0 || b.Height <= 0 || b.Width > MaxPixels || b.Height > MaxPixels/b.Width {
		return nil, ErrMalformed
	}
	switch b.BitsPerPixel {
	case 8:
		if palette == nil {
			return nil, ErrMalformed
		}
	case 15, 16, 24, 32:
	default:
		return nil, ErrMalformed
	}
	if b.Compressed && b.BitsPerPixel == 32 {
		return decodePlanar(b.Width, b.Height, b.Data)
	}
	size := (b.BitsPerPixel + 7) / 8
	var pixels []uint32
	if b.Compressed {
		var err error
		if pixels, err = decodeInterleaved(b.Width, b.Height, b.BitsPerPixel, b.Data); err != nil {
			return nil, err
		}
	} else {
		// Each row is padded to a multiple of four bytes.
		stride := (b.Width*size + 3) &^ 3
		if len(b.Data) != stride*b.Height {
			return nil, ErrMalformed
		}
		pixels = make([]uint32, 0, b.Width*b.Height)
		for y := range b.Height {
			row := b.Data[y*stride:]
			for x := range b.Width {
				pixels = append(pixels, pixel(row[x*size:], size))
			}
		}
	}
	img := image.NewRGBA(image.Rect(0, 0, b.Width, b.Height))
	for i, v := range pixels {
		// Rows are sent from the bottom up.
		img.SetRGBA(i%b.Width, b.Height-1-i/b.Width, rgba(v, b.BitsPerPixel, palette))
	}
	return img, nil
}

// pixel reads a little-endian pixel of size bytes. The fourth byte of a 32 bit
// pixel is not used.
func pixel(b []byte, size int) uint32 {
	v := uint32(b[0])
	if size > 1 {
		v |= uint32(b[1]) << 8
	}
	if size > 2 {
		v |= uint32(b[2]) << 16
	}
	return v
}

func rgba(v uint32, bpp int, palette *Palette) color.RGBA {
	five := func(c uint32) uint8 { return uint8(c<<3 | c>>2) }
	switch bpp {
	case 8:
		c := palette[uint8(v)]
		c.A = 0xff
		return c
	case 15:
		return color.RGBA{five(v >> 10 & 0x1f), five(v >> 5 & 0x1f), five(v & 0x1f), 0xff}
	case 16:
		g := v >> 5 & 0x3f
		return color.RGBA{five(v >> 11 & 0x1f), uint8(g<<2 | g>>4), five(v & 0x1f), 0xff}
	}
	return color.RGBA{uint8(v >> 16), uint8(v >> 8), uint8(v), 0xff}
}
