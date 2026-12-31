// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package wire is what the decoding sandbox and its guest say to each other:
// a request holds one bitmap, a response its pixels.
package wire

import (
	"bufio"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"io"

	"github.com/paktek123/hadd/internal/rdpbitmap"
)

// MaxData is the most bitmap data a request carries: what an uncompressed
// bitmap of rdpbitmap.MaxPixels takes at the largest depth.
const MaxData = 4 * rdpbitmap.MaxPixels

// The status byte a response starts with. StatusDecoded is followed by four
// bytes for each pixel.
const (
	StatusDecoded   = 0
	StatusMalformed = 1
)

const (
	headerLen      = 16
	paletteLen     = 3 * 256
	flagCompressed = 1
	flagPalette    = 2
)

// ErrRequest means a request could not be read, or was not one.
var ErrRequest = errors.New("invalid decoding request")

// WriteRequest writes the request to decode b. b must be within the limits of
// rdpbitmap.Decode and MaxData.
func WriteRequest(w io.Writer, b rdpbitmap.Bitmap, palette *rdpbitmap.Palette) error {
	if !valid(b.Width, b.Height, b.BitsPerPixel, len(b.Data)) {
		return ErrRequest
	}
	head := make([]byte, headerLen, headerLen+paletteLen)
	binary.LittleEndian.PutUint32(head, uint32(b.Width))
	binary.LittleEndian.PutUint32(head[4:], uint32(b.Height))
	head[8] = byte(b.BitsPerPixel)
	if b.Compressed {
		head[9] |= flagCompressed
	}
	binary.LittleEndian.PutUint32(head[12:], uint32(len(b.Data)))
	if palette != nil && b.BitsPerPixel == 8 {
		head[9] |= flagPalette
		for _, c := range palette {
			head = append(head, c.R, c.G, c.B)
		}
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	// Not even an empty write: on a pipe it waits for a read, and the guest
	// has all of the request by now.
	if len(b.Data) == 0 {
		return nil
	}
	_, err := w.Write(b.Data)
	return err
}

func valid(width, height, bpp, data int) bool {
	return width > 0 && height > 0 && width <= rdpbitmap.MaxPixels && height <= rdpbitmap.MaxPixels/width &&
		bpp > 0 && bpp <= 32 && data <= MaxData
}

// Serve answers the requests of r on w until r ends between two requests.
func Serve(r io.Reader, w io.Writer) error {
	in, out := bufio.NewReader(r), bufio.NewWriter(w)
	for {
		head := make([]byte, headerLen)
		if _, err := io.ReadFull(in, head); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return ErrRequest
		}
		width, height := int(binary.LittleEndian.Uint32(head)), int(binary.LittleEndian.Uint32(head[4:]))
		size := int(binary.LittleEndian.Uint32(head[12:]))
		if !valid(width, height, int(head[8]), size) {
			return ErrRequest
		}
		var palette *rdpbitmap.Palette
		if head[9]&flagPalette != 0 {
			raw := make([]byte, paletteLen)
			if _, err := io.ReadFull(in, raw); err != nil {
				return ErrRequest
			}
			palette = &rdpbitmap.Palette{}
			for i := range palette {
				palette[i] = color.RGBA{R: raw[3*i], G: raw[3*i+1], B: raw[3*i+2], A: 0xff}
			}
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(in, data); err != nil {
			return ErrRequest
		}
		img, err := rdpbitmap.Decode(rdpbitmap.Bitmap{
			Width: width, Height: height, BitsPerPixel: int(head[8]),
			Compressed: head[9]&flagCompressed != 0, Data: data,
		}, palette)
		if err := respond(out, img, err); err != nil {
			return err
		}
	}
}

func respond(w *bufio.Writer, img *image.RGBA, err error) error {
	if err != nil {
		if err := w.WriteByte(StatusMalformed); err != nil {
			return err
		}
		return w.Flush()
	}
	if err := w.WriteByte(StatusDecoded); err != nil {
		return err
	}
	if _, err := w.Write(img.Pix); err != nil {
		return err
	}
	return w.Flush()
}
