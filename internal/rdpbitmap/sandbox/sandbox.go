// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package sandbox runs the decoders of package rdpbitmap in a WebAssembly
// sandbox, as recordings are untrusted. The guest has no file system, network,
// environment or arguments: it is given bitmaps and returns pixels, within a
// memory limit and the deadline of each call.
//
// The guest is built by scripts/rdp-decoder.sh into the module directory before
// hadd is built. A build without it can not decode: New returns ErrNotBuilt.
package sandbox

import (
	"context"
	"embed"
	"errors"
	"image"
	"io"
	"sync"

	"github.com/paktek123/hadd/internal/rdpbitmap"
	"github.com/paktek123/hadd/internal/rdpbitmap/wire"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed module
var module embed.FS

// memoryPages is the most memory the guest may have, in pages of 64 KiB. It is
// 512 MiB, which holds the largest bitmap and what decoding it takes.
const memoryPages = 8192

var (
	// ErrNotBuilt means hadd was built without the decoder.
	ErrNotBuilt = errors.New("this build of hadd has no rdp recording decoder")
	// ErrStopped means the decoder ended and decodes nothing more. It carries
	// no content of a bitmap.
	ErrStopped = errors.New("rdp recording decoder stopped")
)

// Decoder is one running guest. Its methods may be called from several
// goroutines; calls to Decode take turns.
type Decoder struct {
	runtime wazero.Runtime
	// stop ends the guest.
	stop func()
	done chan struct{}

	mu      sync.Mutex
	stopped bool
	in      *io.PipeWriter
	out     *io.PipeReader
}

// New starts a Decoder. It must be closed.
func New(ctx context.Context) (*Decoder, error) {
	code, err := module.ReadFile("module/decoder.wasm")
	if err != nil {
		return nil, ErrNotBuilt
	}
	return start(ctx, code)
}

func start(ctx context.Context, code []byte) (_ *Decoder, retErr error) {
	runtime := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().
		WithMemoryLimitPages(memoryPages).
		WithCloseOnContextDone(true))
	defer func() {
		if retErr != nil {
			_ = runtime.Close(context.WithoutCancel(ctx))
		}
	}()
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, runtime); err != nil {
		return nil, ErrStopped
	}
	compiled, err := runtime.CompileModule(ctx, code)
	if err != nil {
		return nil, ErrStopped
	}
	guestIn, in := io.Pipe()
	out, guestOut := io.Pipe()
	// The guest outlives ctx: it ends at Close, or with a call that runs out
	// of time.
	guestCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	d := &Decoder{runtime: runtime, done: make(chan struct{}), in: in, out: out}
	d.stop = sync.OnceFunc(func() {
		cancel()
		_ = guestIn.CloseWithError(ErrStopped)
		_ = guestOut.CloseWithError(ErrStopped)
	})
	go func() {
		defer close(d.done)
		defer d.stop()
		// Nothing is given to the guest but its input and output. The error is
		// dropped: the pipes closing is what a caller sees.
		_, _ = runtime.InstantiateModule(guestCtx, compiled, wazero.NewModuleConfig().
			WithStdin(guestIn).WithStdout(guestOut))
	}()
	return d, nil
}

// Decode is rdpbitmap.Decode in the sandbox. It returns
// rdpbitmap.ErrMalformed for a bitmap that can not be decoded, after which the
// Decoder can be used again. When ctx ends during a call, the Decoder stops.
func (d *Decoder) Decode(ctx context.Context, b rdpbitmap.Bitmap, palette *rdpbitmap.Palette) (*image.RGBA, error) {
	// What the guest may answer is fixed by these, before it is asked.
	if b.Width <= 0 || b.Height <= 0 || b.Width > rdpbitmap.MaxPixels || b.Height > rdpbitmap.MaxPixels/b.Width ||
		b.BitsPerPixel <= 0 || b.BitsPerPixel > 32 || len(b.Data) > wire.MaxData {
		return nil, rdpbitmap.ErrMalformed
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.stopped {
		return nil, ErrStopped
	}
	unwatch := context.AfterFunc(ctx, d.stop)
	img, err := d.exchange(b, palette)
	if !unwatch() {
		d.stopped = true
	}
	if errors.Is(err, ErrStopped) {
		d.stopped = true
		d.stop()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
	}
	return img, err
}

func (d *Decoder) exchange(b rdpbitmap.Bitmap, palette *rdpbitmap.Palette) (*image.RGBA, error) {
	if err := wire.WriteRequest(d.in, b, palette); err != nil {
		return nil, ErrStopped
	}
	status := []byte{0}
	if _, err := io.ReadFull(d.out, status); err != nil {
		return nil, ErrStopped
	}
	switch status[0] {
	case wire.StatusMalformed:
		return nil, rdpbitmap.ErrMalformed
	case wire.StatusDecoded:
		img := image.NewRGBA(image.Rect(0, 0, b.Width, b.Height))
		if _, err := io.ReadFull(d.out, img.Pix); err != nil {
			return nil, ErrStopped
		}
		return img, nil
	}
	return nil, ErrStopped
}

// Close ends the guest and frees its memory.
func (d *Decoder) Close(ctx context.Context) error {
	d.stop()
	<-d.done
	return d.runtime.Close(ctx)
}
