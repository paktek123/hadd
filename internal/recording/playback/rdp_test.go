// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package playback_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	bsrrdp "github.com/paktek123/hadd/internal/bsr/rdp"
	"github.com/paktek123/hadd/internal/bsr/rdp/recorder"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/rdpbitmap"
	"github.com/paktek123/hadd/internal/recording/playback"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// direct decodes without the sandbox, which only for packets made here is safe.
type direct struct{}

func (direct) Decode(_ context.Context, b rdpbitmap.Bitmap, p *rdpbitmap.Palette) (*image.RGBA, error) {
	return rdpbitmap.Decode(b, p)
}

func le(values ...uint16) []byte {
	var out []byte
	for _, v := range values {
		out = binary.LittleEndian.AppendUint16(out, v)
	}
	return out
}

// onChannel is a TPKT packet with data from the server on an MCS channel.
func onChannel(channel uint16, data []byte) []byte {
	out := []byte{3, 0, 0, 0, 0x02, 0xf0, 0x80, 0x68, 0, 1}
	out = binary.BigEndian.AppendUint16(out, channel)
	out = append(out, 0x70, 0x80|byte(len(data)>>8), byte(len(data)))
	out = append(out, data...)
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	return out
}

func control(pduType uint16, body []byte) []byte {
	return append(le(uint16(6+len(body)), 0x10|pduType, 1002), body...)
}

// demandActive is the Demand Active of a screen of the given size.
func demandActive(width, height uint16) []byte {
	set := append(le(2, 28, 24, 1, 1, 1, width, height), make([]byte, 28-16)...)
	body := append(le(1, 0, 4, uint16(4+len(set))), "RDP\x00"...)
	body = append(append(body, le(1, 0)...), set...)
	return onChannel(1003, control(1, append(body, 0, 0, 0, 0)))
}

// update is a bitmap update of one uncompressed 24 bit bitmap of one colour.
func update(left, top, width, height uint16, c color.RGBA) []byte {
	stride := (int(width)*3 + 3) &^ 3
	pixels := make([]byte, stride*int(height))
	for y := range int(height) {
		for x := range int(width) {
			copy(pixels[y*stride+3*x:], []byte{c.B, c.G, c.R})
		}
	}
	out := le(1, 1, left, top, left+width-1, top+height-1, width, height, 24, 0, uint16(len(pixels)))
	return append(out, pixels...)
}

func slowPath(update []byte) []byte {
	body := append([]byte{1, 0, 0, 0, 0, 1, 0, 0, 2, 0, 0, 0}, update...)
	return onChannel(1003, control(7, body))
}

// fastPath is a fast-path packet of one update; fragment is 0 for a whole one.
func fastPath(code, fragment byte, data []byte) []byte {
	out := []byte{0, 0, 0, code | fragment<<4}
	out = append(out, le(uint16(len(data)))...)
	out = append(out, data...)
	out[1], out[2] = 0x80|byte(len(out)>>8), byte(len(out))
	return out
}

// recordRdp records the server's packets, and what a client typed, and returns
// the directory that stands for the bucket.
func recordRdp(t *testing.T, wrapper wrapping.Wrapper, server ...[]byte) string {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	store, err := scratch.New(root, 1<<30)
	require.NoError(t, err)
	require.NoError(t, store.Reserve(sessionId, 1<<20))
	recording, err := bsrfs.New(store, sessionId)
	require.NoError(t, err)
	keys, err := kms.CreateKeys(ctx, wrapper, sessionId)
	require.NoError(t, err)
	session, err := bsr.NewSession(ctx, bsr.TestSessionRecordingMeta(sessionId, bsrrdp.Protocol),
		bsr.TestSessionMeta(sessionId), recording, keys)
	require.NoError(t, err)
	rec, err := recorder.NewRecorder(ctx, session, "cr_playback001")
	require.NoError(t, err)
	// A client packet that would not convert: it must not be read.
	require.NoError(t, rec.Capture(true, []byte("typed-input")))
	for _, p := range server {
		require.NoError(t, rec.Capture(false, p))
	}
	require.NoError(t, rec.Close())
	require.NoError(t, session.EncodeSummary(ctx, &bsr.BaseSessionSummary{Id: sessionId, ConnectionCount: 1}))
	require.NoError(t, session.Close(ctx))
	var dir string
	require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == sessionId+".bsr" {
			dir = filepath.Dir(p)
		}
		return err
	}))
	require.NotEmpty(t, dir)
	return dir
}

func images(t *testing.T, dir string, wrapper wrapping.Wrapper) ([]image.Image, error) {
	t.Helper()
	ctx := context.Background()
	var out bytes.Buffer
	if err := playback.Images(ctx, playback.NewFS(sessionId, bucket(dir)), sessionId,
		playback.Unwrapper(ctx, wrapper, sessionId), direct{}, &out); err != nil {
		return nil, err
	}
	z, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	require.NoError(t, err)
	var all []image.Image
	require.NotEmpty(t, z.File)
	last := z.File[len(z.File)-1]
	require.Equal(t, "player.html", last.Name)
	page, err := fs.ReadFile(z, last.Name)
	require.NoError(t, err)
	assert.NotContains(t, string(page), "= FRAMES;")
	assert.NotContains(t, string(page), "typed-input")
	for _, file := range z.File[:len(z.File)-1] {
		assert.Contains(t, string(page), `"`+file.Name+`"]`)
		assert.Regexp(t, `^frame-\d{5}-\d{6}\.\d{3}s\.png$`, file.Name)
		r, err := file.Open()
		require.NoError(t, err)
		img, err := png.Decode(r)
		require.NoError(t, err)
		require.NoError(t, r.Close())
		all = append(all, img)
	}
	return all, nil
}

func TestImages(t *testing.T) {
	wrapper := kms.TestWrapper(t)
	red := color.RGBA{0xff, 0, 0, 0xff}
	blue := color.RGBA{0, 0, 0xff, 0xff}
	black := color.RGBA{0, 0, 0, 0xff}

	// A licensing packet, then data of another channel, which are left out.
	licence := onChannel(1003, []byte{0x80, 0, 0, 0, 1, 2, 3, 4})
	clipboard := onChannel(1005, slowPath(update(0, 0, 4, 4, red)))
	second := update(4, 4, 4, 4, blue)
	dir := recordRdp(t, wrapper,
		licence, demandActive(8, 8), clipboard,
		slowPath(update(0, 0, 4, 4, red)),
		fastPath(1, 2, second[:10]), fastPath(1, 3, second[10:20]), fastPath(1, 1, second[20:]),
		fastPath(0x5, 0, nil), // a hidden pointer
	)
	all, err := images(t, dir, wrapper)
	require.NoError(t, err)
	require.NotEmpty(t, all)
	last := all[len(all)-1]
	assert.Equal(t, image.Rect(0, 0, 8, 8), last.Bounds())
	rgba := func(x, y int) color.RGBA { return color.RGBAModel.Convert(last.At(x, y)).(color.RGBA) }
	assert.Equal(t, red, rgba(0, 0))
	assert.Equal(t, blue, rgba(7, 7))
	assert.Equal(t, black, rgba(7, 0))

	for name, tc := range map[string]struct {
		packets [][]byte
		want    error
	}{
		"no updates":         {[][]byte{demandActive(8, 8)}, playback.ErrNoImages},
		"drawing orders":     {[][]byte{demandActive(8, 8), fastPath(0, 0, []byte{1})}, playback.ErrUnsupportedGraphics},
		"surface commands":   {[][]byte{demandActive(8, 8), fastPath(4, 0, []byte{1})}, playback.ErrUnsupportedGraphics},
		"slow-path orders":   {[][]byte{demandActive(8, 8), slowPath(le(0, 0))}, playback.ErrUnsupportedGraphics},
		"before the screen":  {[][]byte{fastPath(1, 0, update(0, 0, 4, 4, red))}, playback.ErrUnsupportedGraphics},
		"a huge screen":      {[][]byte{demandActive(65000, 65000)}, playback.ErrImagesTooLarge},
		"a huge bitmap":      {[][]byte{demandActive(8, 8), slowPath(update(0, 0, 200, 1, red))}, playback.ErrUnsupportedGraphics},
		"a lone last part":   {[][]byte{demandActive(8, 8), fastPath(1, 1, second)}, playback.ErrUnsupportedGraphics},
		"a cut short update": {[][]byte{demandActive(8, 8), slowPath(second[:30])}, playback.ErrUnsupportedGraphics},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := images(t, recordRdp(t, wrapper, tc.packets...), wrapper)
			assert.ErrorIs(t, err, tc.want)
		})
	}

	t.Run("changed on the way", func(t *testing.T) {
		var messages string
		require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Name() == "messages-outbound.data" {
				messages = p
			}
			return err
		}))
		content, err := os.ReadFile(messages)
		require.NoError(t, err)
		content[len(content)/2] ^= 1
		require.NoError(t, os.WriteFile(messages, content, 0o600))
		_, err = images(t, dir, wrapper)
		assert.Error(t, err)
	})
}

func FuzzImages(f *testing.F) {
	f.Add(demandActive(8, 8), slowPath(update(0, 0, 4, 4, color.RGBA{1, 2, 3, 0xff})))
	f.Add(demandActive(8, 8), fastPath(1, 0, update(0, 0, 4, 4, color.RGBA{1, 2, 3, 0xff})))
	f.Fuzz(func(t *testing.T, first, second []byte) {
		playback.ScreenPackets(context.Background(), direct{}, first, second)
	})
}
