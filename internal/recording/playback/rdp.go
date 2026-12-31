// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package playback

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	bsrrdp "github.com/paktek123/hadd/internal/bsr/rdp"
	"github.com/paktek123/hadd/internal/rdpbitmap"
	"github.com/paktek123/hadd/internal/storage"
)

// An rdp recording is exported as pictures of the screen. Only what the server
// sent is read, and of that only the bitmap and palette updates: what the user
// typed, the clipboard and every other channel are left out. Section numbers
// are of MS-RDPBCGR.

var (
	// ErrNoImages is returned for an rdp recording that draws nothing.
	ErrNoImages = errors.New("playback: the recording has no screen updates")
	// ErrUnsupportedGraphics is returned for an rdp recording with screen
	// updates that can not be read, so that no partial picture is given out as
	// the whole.
	ErrUnsupportedGraphics = errors.New("playback: the recording has graphics that can not be converted")
	// ErrImagesTooLarge is returned when the pictures exceed their limits.
	ErrImagesTooLarge = errors.New("playback: the pictures of the recording are too large")
)

// player is a page that plays the pictures, once the zip is unpacked. FRAMES in
// it stands for their list.
//
//go:embed player.html
var player []byte

// BitmapDecoder decodes the bitmaps of a recording. Recordings are untrusted,
// so hadd gives it the sandbox of package rdpbitmap/sandbox.
type BitmapDecoder interface {
	Decode(context.Context, rdpbitmap.Bitmap, *rdpbitmap.Palette) (*image.RGBA, error)
}

const (
	// minFrameInterval is the least time between two pictures. A long
	// recording has a longer one, so that it has about maxFrames pictures.
	minFrameInterval = time.Second
	maxFrames        = 600
	// maxImageBytes bounds the zip of one recording.
	maxImageBytes = 512 << 20
	// maxSide is the longest side of a screen.
	maxSide = 8192
	// maxTilePadding is how far a bitmap may be larger than the screen.
	maxTilePadding = 64
	// maxUpdateSize bounds a fast-path update sent in fragments.
	maxUpdateSize = 32 << 20
)

// Images writes to w a zip of PNG pictures of the screen of the rdp session
// recorded under sessionId, in time order, each named after its time from the
// start of the recording, and player.html, which plays them. The whole recording is checked against its signed
// checksums, and the caller must discard what was written to w when an error is
// returned.
func Images(ctx context.Context, f storage.FS, sessionId string, unwrap kms.KeyUnwrapCallbackFunc, decoder BitmapDecoder, w io.Writer) error {
	const op = "playback.Images"
	if decoder == nil || w == nil {
		return fmt.Errorf("%s: %w", op, bsr.ErrInvalidParameter)
	}
	session, err := bsr.OpenSession(ctx, sessionId, f, unwrap)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = session.Close(ctx) }()
	if session.Meta.Id != sessionId || session.Meta.Protocol != bsrrdp.Protocol {
		return fmt.Errorf("%s: not the rdp recording of this session", op)
	}
	// A session has one recorded connection, so one screen.
	ids := session.ConnectionIds()
	if len(ids) != 1 {
		return fmt.Errorf("%s: an rdp recording has one connection", op)
	}
	conn, err := session.OpenConnection(ctx, ids[0])
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = conn.Close(ctx) }()

	interval := minFrameInterval
	if s, ok := conn.Summary.(*bsr.BaseConnectionSummary); ok {
		interval = max(interval, s.EndTime.Sub(s.StartTime)/maxFrames)
	}
	// What the server sent, and nothing of what the client did.
	scanner, err := conn.OpenMessageScanner(ctx, bsr.Outbound)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = scanner.Close() }()

	out := &frames{zip: zip.NewWriter(&limitedWriter{w: w, left: maxImageBytes}), interval: interval}
	screen := &screen{decoder: decoder, frames: out}
	var ended bool
	err = bsr.ChunkWalk(ctx, scanner, func(ctx context.Context, c bsr.Chunk) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch c := c.(type) {
		case *bsrrdp.DataChunk:
			return screen.packet(ctx, c.GetTimestamp().AsTime(), c.Data)
		case *bsr.EndChunk:
			ended = true
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if !ended {
		return fmt.Errorf("%s: the recording has no end", op)
	}
	if err := out.flush(screen.canvas); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if out.count == 0 {
		return ErrNoImages
	}
	if err := out.player(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if err := out.zip.Close(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	return nil
}

// frames are the pictures written so far.
type frames struct {
	zip      *zip.Writer
	interval time.Duration
	count    int
	// list holds the time in seconds and the name of each picture.
	list [][2]any
	// start is the time of the first packet.
	start, written, changed time.Time
	// dirty means the screen changed after the last picture.
	dirty bool
}

// due writes the screen as it was before a change at now, when enough time has
// passed since the last picture.
func (f *frames) due(now time.Time, canvas *image.RGBA) error {
	last := f.written
	if f.count == 0 {
		last = f.start
	}
	if !f.dirty || now.Sub(last) < f.interval {
		return nil
	}
	return f.flush(canvas)
}

// flush writes the screen, if it changed since the last picture.
func (f *frames) flush(canvas *image.RGBA) error {
	if !f.dirty {
		return nil
	}
	if f.count > maxFrames*2 {
		return ErrImagesTooLarge
	}
	f.count++
	at := max(f.changed.Sub(f.start), 0)
	name := fmt.Sprintf("frame-%05d-%010.3fs.png", f.count, at.Seconds())
	f.list = append(f.list, [2]any{at.Seconds(), name})
	// A png is compressed already.
	entry, err := f.zip.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		return err
	}
	encoder := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := encoder.Encode(entry, canvas); err != nil {
		return err
	}
	f.written, f.dirty = f.changed, false
	return nil
}

// player writes the page that plays the pictures. Nothing of the recording is
// in it but their times.
func (f *frames) player() error {
	list, err := json.Marshal(f.list)
	if err != nil {
		return err
	}
	entry, err := f.zip.Create("player.html")
	if err != nil {
		return err
	}
	_, err = entry.Write(bytes.Replace(player, []byte("FRAMES;"), append(list, ';'), 1))
	return err
}

// limitedWriter fails once more than left bytes are written.
type limitedWriter struct {
	w    io.Writer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.left -= len(p); l.left < 0 {
		return 0, ErrImagesTooLarge
	}
	return l.w.Write(p)
}

const (
	// Share control PDU types (2.2.8.1.1.1.1).
	pduDemandActive = 0x01
	pduData         = 0x07
	// The pduType2 of a slow-path graphics update (2.2.9.1.1.3) and its update
	// types, which fast-path update codes share for bitmap and palette.
	pduUpdate         = 0x02
	updateBitmap      = 0x0001
	updatePalette     = 0x0002
	updateSynchronize = 0x0003

	capSetBitmap = 0x0002

	// Flags of a bitmap (2.2.9.1.1.3.1.2.2).
	bitmapCompression = 0x0001
	noCompressionHdr  = 0x0400
)

// screen follows the server's packets and draws them.
type screen struct {
	decoder BitmapDecoder
	frames  *frames

	// channel is the I/O channel, known from the first Demand Active.
	channel uint16
	canvas  *image.RGBA
	palette *rdpbitmap.Palette
	// fragments of a fast-path update, of code fragmentCode.
	fragments    []byte
	fragmentCode byte
	now          time.Time
}

// packet reads one TPKT or fast-path packet of the server.
func (s *screen) packet(ctx context.Context, at time.Time, p []byte) error {
	if s.frames.start.IsZero() {
		s.frames.start = at
	}
	s.now = at
	if len(p) < 2 {
		return ErrUnsupportedGraphics
	}
	if p[0] != 3 {
		return s.fastPath(ctx, p)
	}
	// An X.224 data header, then an MCS Send Data Indication: initiator,
	// channel, priority and a length of one or two bytes.
	const mcsAt, channelAt = 7, 10
	if len(p) < channelAt+4 || p[mcsAt] != 0x68 {
		return nil
	}
	channel := binary.BigEndian.Uint16(p[channelAt:])
	if s.channel != 0 && channel != s.channel {
		return nil
	}
	start := channelAt + 4
	if p[start-1]&0x80 != 0 {
		start++
	}
	data := p[min(start, len(p)):]
	// A licensing packet starts with a security header (SEC_LICENSE_PKT), and
	// comes before the screen is active.
	if s.channel == 0 && len(data) >= 4 && binary.LittleEndian.Uint16(data)&0x0080 != 0 &&
		binary.LittleEndian.Uint16(data[2:]) == 0 {
		return nil
	}
	// Share control PDUs, one after the other. Anything else ends the walk.
	for len(data) >= 6 {
		size := int(binary.LittleEndian.Uint16(data))
		if size == 0x8000 { // a flow control PDU
			data = data[min(8, len(data)):]
			continue
		}
		if size < 6 || size > len(data) {
			return nil
		}
		switch data[2] & 0x0f {
		case pduDemandActive:
			if err := s.resize(data[6:size]); err != nil {
				return err
			}
			s.channel = channel
		case pduData:
			// Share ID, padding, stream, length, pduType2, compression type
			// and compressed length.
			if s.channel == 0 || size < 18 {
				break
			}
			if data[15]&0x20 != 0 {
				return ErrUnsupportedGraphics
			}
			if data[14] != pduUpdate {
				break
			}
			if size < 20 {
				return ErrUnsupportedGraphics
			}
			if err := s.update(ctx, data[18:size]); err != nil {
				return err
			}
		}
		data = data[size:]
	}
	return nil
}

// resize takes the size of the screen from a Demand Active PDU after its share
// control header (2.2.1.13.1).
func (s *screen) resize(body []byte) error {
	// Share ID, then the lengths of the source descriptor and of the
	// capability sets.
	if len(body) < 8 {
		return ErrUnsupportedGraphics
	}
	at := 8 + int(binary.LittleEndian.Uint16(body[4:]))
	if len(body) < at+4 {
		return ErrUnsupportedGraphics
	}
	count := int(binary.LittleEndian.Uint16(body[at:]))
	at += 4
	for range count {
		if len(body) < at+4 {
			return ErrUnsupportedGraphics
		}
		kind, size := binary.LittleEndian.Uint16(body[at:]), int(binary.LittleEndian.Uint16(body[at+2:]))
		if size < 4 || at+size > len(body) {
			return ErrUnsupportedGraphics
		}
		if kind != capSetBitmap {
			at += size
			continue
		}
		if size < 16 {
			return ErrUnsupportedGraphics
		}
		width := int(binary.LittleEndian.Uint16(body[at+12:]))
		height := int(binary.LittleEndian.Uint16(body[at+14:]))
		if width <= 0 || height <= 0 || width > maxSide || height > maxSide || width*height > rdpbitmap.MaxPixels {
			return ErrImagesTooLarge
		}
		if s.canvas != nil && s.canvas.Rect.Dx() == width && s.canvas.Rect.Dy() == height {
			return nil
		}
		if err := s.frames.flush(s.canvas); err != nil {
			return err
		}
		s.canvas = image.NewRGBA(image.Rect(0, 0, width, height))
		draw.Draw(s.canvas, s.canvas.Rect, image.Black, image.Point{}, draw.Src)
		return nil
	}
	return ErrUnsupportedGraphics
}

// fastPath reads the updates of a fast-path output packet (2.2.9.1.2).
func (s *screen) fastPath(ctx context.Context, p []byte) error {
	at := 2
	if p[1]&0x80 != 0 {
		at = 3
	}
	for at < len(p) {
		header := p[at]
		at++
		// A compression byte follows only when its flag is set.
		switch header >> 6 {
		case 0:
		case 2:
			if at >= len(p) || p[at]&0x20 != 0 {
				return ErrUnsupportedGraphics
			}
			at++
		default:
			return ErrUnsupportedGraphics
		}
		if at+2 > len(p) {
			return ErrUnsupportedGraphics
		}
		end := at + 2 + int(binary.LittleEndian.Uint16(p[at:]))
		if end > len(p) {
			return ErrUnsupportedGraphics
		}
		data := p[at+2 : end]
		at = end
		code := header & 0x0f
		switch code {
		case updateBitmap, updatePalette:
		// Synchronize and the pointer updates, which are not drawn.
		case 0x3, 0x5, 0x6, 0x8, 0x9, 0xa, 0xb, 0xc:
			continue
		default:
			return ErrUnsupportedGraphics
		}
		const single, last, first, next = 0, 1, 2, 3
		fragment := header >> 4 & 0x3
		switch fragment {
		case single:
		case first:
			s.fragments, s.fragmentCode = append(s.fragments[:0], data...), code
			continue
		case next, last:
			if len(s.fragments) == 0 || s.fragmentCode != code || len(s.fragments)+len(data) > maxUpdateSize {
				return ErrUnsupportedGraphics
			}
			s.fragments = append(s.fragments, data...)
			if fragment == next {
				continue
			}
			data, s.fragments = s.fragments, s.fragments[:0]
		}
		if len(data) < 2 || binary.LittleEndian.Uint16(data) != uint16(code) {
			return ErrUnsupportedGraphics
		}
		if err := s.update(ctx, data); err != nil {
			return err
		}
	}
	return nil
}

// update draws a graphics update, which starts with its update type.
func (s *screen) update(ctx context.Context, data []byte) error {
	if len(data) < 2 {
		return ErrUnsupportedGraphics
	}
	switch binary.LittleEndian.Uint16(data) {
	case updateSynchronize:
		return nil
	case updatePalette:
		// Padding, then the number of colours, which is 256.
		if len(data) != 8+256*3 || binary.LittleEndian.Uint32(data[4:]) != 256 {
			return ErrUnsupportedGraphics
		}
		s.palette = new(rdpbitmap.Palette)
		for i := range s.palette {
			c := data[8+3*i:]
			s.palette[i].R, s.palette[i].G, s.palette[i].B, s.palette[i].A = c[0], c[1], c[2], 0xff
		}
		return nil
	case updateBitmap:
		return s.bitmaps(ctx, data[2:])
	}
	return ErrUnsupportedGraphics
}

// bitmaps draws the rectangles of a bitmap update (2.2.9.1.1.3.1.2).
func (s *screen) bitmaps(ctx context.Context, data []byte) error {
	if s.canvas == nil || len(data) < 2 {
		return ErrUnsupportedGraphics
	}
	count := int(binary.LittleEndian.Uint16(data))
	data = data[2:]
	if count > 0 {
		if err := s.frames.due(s.now, s.canvas); err != nil {
			return err
		}
	}
	for range count {
		const headerLen = 18
		if len(data) < headerLen {
			return ErrUnsupportedGraphics
		}
		field := func(i int) int { return int(binary.LittleEndian.Uint16(data[2*i:])) }
		left, top, right, bottom := field(0), field(1), field(2), field(3)
		b := rdpbitmap.Bitmap{Width: field(4), Height: field(5), BitsPerPixel: field(6)}
		flags, length := field(7), field(8)
		if len(data) < headerLen+length || right < left || bottom < top ||
			b.Width > s.canvas.Rect.Dx()+maxTilePadding || b.Height > s.canvas.Rect.Dy()+maxTilePadding {
			return ErrUnsupportedGraphics
		}
		b.Data = data[headerLen : headerLen+length]
		data = data[headerLen+length:]
		if flags&bitmapCompression != 0 {
			b.Compressed = true
			if flags&noCompressionHdr == 0 {
				if len(b.Data) < 8 {
					return ErrUnsupportedGraphics
				}
				b.Data = b.Data[8:]
			}
		}
		img, err := s.decoder.Decode(ctx, b, s.palette)
		if errors.Is(err, rdpbitmap.ErrMalformed) {
			return ErrUnsupportedGraphics
		}
		if err != nil {
			return err
		}
		// The bitmap may be wider than its place, which is inclusive.
		draw.Draw(s.canvas, image.Rect(left, top, right+1, bottom+1), img, image.Point{}, draw.Src)
		s.frames.dirty, s.frames.changed = true, s.now
	}
	return nil
}
