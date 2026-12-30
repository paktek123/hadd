// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/rdpbitmap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// build compiles a guest, so that the tests do not depend on the module
// directory having been filled.
func build(t *testing.T, pkg string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "guest.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	msg, err := cmd.CombinedOutput()
	require.NoError(t, err, string(msg))
	code, err := os.ReadFile(out)
	require.NoError(t, err)
	return code
}

func decoder(t *testing.T, pkg string) *Decoder {
	t.Helper()
	d, err := start(context.Background(), build(t, pkg))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, d.Close(context.Background())) })
	return d
}

var one = rdpbitmap.Bitmap{Width: 1, Height: 1, BitsPerPixel: 16, Compressed: true, Data: []byte{0xfd}}

func TestDecoder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := decoder(t, "./guest")
	palette := &rdpbitmap.Palette{1: {R: 9, G: 8, B: 7, A: 0xff}}
	for name, b := range map[string]rdpbitmap.Bitmap{
		"uncompressed": {Width: 2, Height: 2, BitsPerPixel: 16, Data: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		"palette":      {Width: 1, Height: 1, BitsPerPixel: 8, Data: []byte{1, 0, 0, 0}},
		"interleaved":  one,
		"planar":       {Width: 2, Height: 1, BitsPerPixel: 32, Compressed: true, Data: []byte{0x20, 1, 2, 3, 4, 5, 6}},
	} {
		want, err := rdpbitmap.Decode(b, palette)
		require.NoError(t, err, name)
		got, err := d.Decode(ctx, b, palette)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}

	// A bitmap that can not be decoded does not stop the decoder.
	for _, b := range []rdpbitmap.Bitmap{
		{Width: 1, Height: 1, BitsPerPixel: 16},
		{Width: 1, Height: 1, BitsPerPixel: 8, Data: []byte{1, 0, 0, 0}},
		{Width: -1, Height: 1, BitsPerPixel: 16},
		{Width: rdpbitmap.MaxPixels, Height: rdpbitmap.MaxPixels, BitsPerPixel: 16},
	} {
		_, err := d.Decode(ctx, b, nil)
		assert.ErrorIs(t, err, rdpbitmap.ErrMalformed)
	}
	_, err := d.Decode(ctx, one, nil)
	require.NoError(t, err)

	// The largest bitmap fits the memory limit, more than once.
	large := rdpbitmap.Bitmap{Width: 4096, Height: 4096, BitsPerPixel: 32, Data: make([]byte, 4*rdpbitmap.MaxPixels)}
	for range 3 {
		_, err := d.Decode(ctx, large, nil)
		require.NoError(t, err)
	}
}

func TestDecoder_Deadline(t *testing.T) {
	t.Parallel()
	d := decoder(t, "./testdata/loop")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := d.Decode(ctx, one, nil)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = d.Decode(context.Background(), one, nil)
	assert.ErrorIs(t, err, ErrStopped)
}

func TestDecoder_GuestEnds(t *testing.T) {
	t.Parallel()
	d := decoder(t, "./testdata/exit")
	for range 2 {
		_, err := d.Decode(context.Background(), one, nil)
		assert.ErrorIs(t, err, ErrStopped)
	}
}

func TestStart_NotWebAssembly(t *testing.T) {
	t.Parallel()
	_, err := start(context.Background(), []byte("not a module"))
	assert.ErrorIs(t, err, ErrStopped)
}

// New gives the guest of this build, or says that there is none.
func TestNew(t *testing.T) {
	t.Parallel()
	d, err := New(context.Background())
	if _, statErr := module.ReadFile("module/decoder.wasm"); statErr != nil {
		assert.ErrorIs(t, err, ErrNotBuilt)
		return
	}
	require.NoError(t, err)
	defer func() { assert.NoError(t, d.Close(context.Background())) }()
	_, err = d.Decode(context.Background(), one, nil)
	assert.NoError(t, err)
}
