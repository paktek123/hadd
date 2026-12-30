// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rdpbitmap

import "image"

// The format header of an RDP6_BITMAP_STREAM (MS-RDPEGDI 2.2.2.5.1).
const (
	colorLossLevel    = 0x07
	chromaSubsampling = 0x08
	planesRLE         = 0x10
	noAlphaPlane      = 0x20
)

// decodePlanar decodes an RDP 6.0 bitmap. Colour loss and chroma subsampling
// are not supported: the worker makes the client of a recorded session refuse
// both. An alpha plane is read and not used.
func decodePlanar(width, height int, data []byte) (*image.RGBA, error) {
	if len(data) == 0 || data[0]&(colorLossLevel|chromaSubsampling) != 0 {
		return nil, ErrMalformed
	}
	header := data[0]
	planes := 3
	if header&noAlphaPlane == 0 {
		planes = 4
	}
	rest, n := data[1:], width*height
	// Raw planes may be followed by one byte of padding.
	if header&planesRLE == 0 && len(rest) != planes*n && len(rest) != planes*n+1 {
		return nil, ErrMalformed
	}
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for i := 3; i < len(img.Pix); i += 4 {
		img.Pix[i] = 0xff
	}
	plane := make([]byte, n)
	// Alpha if there is one, then red, green and blue.
	for p := range planes {
		if header&planesRLE == 0 {
			copy(plane, rest)
			rest = rest[n:]
		} else {
			var err error
			if rest, err = decodePlane(plane, width, rest); err != nil {
				return nil, err
			}
		}
		channel := p - (planes - 3)
		if channel < 0 {
			continue
		}
		for i, v := range plane {
			// Rows are sent from the bottom up.
			img.Pix[img.PixOffset(i%width, height-1-i/width)+channel] = v
		}
	}
	if header&planesRLE != 0 && len(rest) != 0 {
		return nil, ErrMalformed
	}
	return img, nil
}

// decodePlane fills plane from the RLE segments at the start of data and
// returns what follows them (MS-RDPEGDI 3.1.9.2). A segment does not cross a
// scanline. After the first scanline the values are differences from the one
// before.
func decodePlane(plane []byte, width int, data []byte) ([]byte, error) {
	for start := 0; start < len(plane); start += width {
		row := plane[start : start+width]
		// last is what a run repeats: a value, or a difference.
		var last byte
		for x := 0; x < width; {
			if len(data) == 0 || data[0] == 0 {
				return nil, ErrMalformed
			}
			run, raw := int(data[0]&0x0f), int(data[0]>>4)
			data = data[1:]
			// A run of 1 or 2 stands for a long run without raw values.
			switch run {
			case 1:
				run, raw = 16+raw, 0
			case 2:
				run, raw = 32+raw, 0
			}
			if raw+run > width-x || raw > len(data) {
				return nil, ErrMalformed
			}
			for i := range raw + run {
				if i < raw {
					last = data[i]
					if start > 0 {
						// Even is twice a difference, odd twice its negation
						// less one.
						last = data[i] >> 1
						if data[i]&1 != 0 {
							last = ^last
						}
					}
				}
				row[x] = last
				if start > 0 {
					row[x] += plane[start-width+x]
				}
				x++
			}
			data = data[raw:]
		}
	}
	return data, nil
}
