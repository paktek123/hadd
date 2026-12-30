// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rdpbitmap

// The compression orders of Interleaved RLE (MS-RDPBCGR 2.2.9.1.1.3.1.2.4),
// named by the value of their regular, lite or one byte header.
const (
	regularBgRun      = 0x0
	regularFgRun      = 0x1
	regularFgBgImage  = 0x2
	regularColorRun   = 0x3
	regularColorImage = 0x4
	liteSetFgRun      = 0xc
	liteSetFgImage    = 0xd
	liteDitheredRun   = 0xe
	megaBgRun         = 0xf0
	megaFgRun         = 0xf1
	megaFgBgImage     = 0xf2
	megaColorRun      = 0xf3
	megaColorImage    = 0xf4
	megaSetFgRun      = 0xf6
	megaSetFgImage    = 0xf7
	megaDitheredRun   = 0xf8
	specialFgBg1      = 0xf9
	specialFgBg2      = 0xfa
	white             = 0xfd
	black             = 0xfe
)

// stream reads the compressed data. After a read past its end, bad is set and
// every read returns zero.
type stream struct {
	data []byte
	bad  bool
}

func (s *stream) take(n int) []byte {
	if s.bad || n > len(s.data) {
		s.bad = true
		return nil
	}
	b := s.data[:n]
	s.data = s.data[n:]
	return b
}

func (s *stream) byte() byte {
	if b := s.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (s *stream) pixel(size int) uint32 {
	if b := s.take(size); b != nil {
		return pixel(b, size)
	}
	return 0
}

// order reads an order header and its run length. The run length of the orders
// with none is zero.
func (s *stream) order() (code byte, run int) {
	header := s.byte()
	switch {
	case header >= 0xf0:
		switch header {
		case specialFgBg1, specialFgBg2, white, black:
			return header, 0
		case megaBgRun, megaFgRun, megaFgBgImage, megaColorRun, megaColorImage,
			megaSetFgRun, megaSetFgImage, megaDitheredRun:
			low := int(s.byte())
			return header, low | int(s.byte())<<8
		}
		s.bad = true
		return header, 0
	case header >= 0xc0:
		code, run = header>>4, int(header&0x0f)
		switch {
		case code == liteSetFgImage && run != 0:
			run *= 8
		case code == liteSetFgImage:
			run = int(s.byte()) + 1
		case run == 0:
			run = int(s.byte()) + 16
		}
		return code, run
	}
	code, run = header>>5, int(header&0x1f)
	switch {
	case code > regularColorImage:
		s.bad = true
	case code == regularFgBgImage && run != 0:
		run *= 8
	case code == regularFgBgImage:
		run = int(s.byte()) + 1
	case run == 0:
		run = int(s.byte()) + 32
	}
	return code, run
}

// decodeInterleaved returns the pixels of the bitmap in the order sent, by the
// procedure of MS-RDPBCGR 3.1.9. The data must fill the bitmap exactly.
func decodeInterleaved(width, height, bpp int, data []byte) ([]uint32, error) {
	size := (bpp + 7) / 8
	whitePixel := uint32(1)<<bpp - 1
	n := width * height
	out := make([]uint32, 0, n)
	in := &stream{data: data}
	fg := whitePixel
	// A background run right after another starts with a foreground pixel.
	insertFg, firstLine := false, true
	// above is the pixel one scanline back, black on the first.
	above := func() uint32 {
		if firstLine {
			return 0
		}
		return out[len(out)-width]
	}
	image := func(mask byte, bits int) {
		for i := range bits {
			v := above()
			if mask&(1<<i) != 0 {
				v ^= fg
			}
			out = append(out, v)
		}
	}
	for len(in.data) > 0 {
		// As the specification does it, the first scanline ends between orders.
		if firstLine && len(out) >= width {
			firstLine, insertFg = false, false
		}
		code, run := in.order()
		// The pixels the order writes, checked before any is.
		pixels := run
		switch code {
		case liteDitheredRun, megaDitheredRun:
			pixels = 2 * run
		case specialFgBg1, specialFgBg2:
			pixels = 8
		case white, black:
			pixels = 1
		}
		if in.bad || pixels > n-len(out) {
			return nil, ErrMalformed
		}
		if code == regularBgRun || code == megaBgRun {
			if insertFg {
				if run == 0 {
					return nil, ErrMalformed
				}
				out = append(out, above()^fg)
				run--
			}
			for range run {
				out = append(out, above())
			}
			insertFg = true
			continue
		}
		insertFg = false
		switch code {
		case regularFgRun, megaFgRun, liteSetFgRun, megaSetFgRun:
			if code == liteSetFgRun || code == megaSetFgRun {
				fg = in.pixel(size)
			}
			for range run {
				out = append(out, above()^fg)
			}
		case liteDitheredRun, megaDitheredRun:
			a := in.pixel(size)
			b := in.pixel(size)
			for range run {
				out = append(out, a, b)
			}
		case regularColorRun, megaColorRun:
			v := in.pixel(size)
			for range run {
				out = append(out, v)
			}
		case regularFgBgImage, megaFgBgImage, liteSetFgImage, megaSetFgImage:
			if code == liteSetFgImage || code == megaSetFgImage {
				fg = in.pixel(size)
			}
			for ; run > 0 && !in.bad; run -= 8 {
				image(in.byte(), min(run, 8))
			}
		case regularColorImage, megaColorImage:
			raw := in.take(run * size)
			for i := 0; i+size <= len(raw); i += size {
				out = append(out, pixel(raw[i:], size))
			}
		case specialFgBg1:
			image(0x03, 8)
		case specialFgBg2:
			image(0x05, 8)
		case white:
			out = append(out, whitePixel)
		case black:
			out = append(out, 0)
		}
		if in.bad {
			return nil, ErrMalformed
		}
	}
	if len(out) != n {
		return nil, ErrMalformed
	}
	return out, nil
}
