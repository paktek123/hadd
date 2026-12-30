// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package playback reads an uploaded session recording and converts it to an
// asciicast.
package playback

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/paktek123/hadd/internal/storage"
)

// MaxObjectSize bounds how much of one stored object is read. A worker keeps a
// whole recording within 256 MiB.
const MaxObjectSize = 512 << 20

var (
	errReadOnly = errors.New("playback: a stored recording is read only")
	errTooLarge = errors.New("playback: a stored object is larger than a recording can be")
)

// Fetch returns the content of the object with the given key.
type Fetch func(ctx context.Context, key string) (io.ReadCloser, error)

// NewFS returns a read only storage.FS over the objects under prefix.
func NewFS(prefix string, fetch Fetch) storage.FS {
	return &remoteContainer{prefix: prefix, fetch: fetch}
}

type remoteContainer struct {
	prefix string
	fetch  Fetch
}

// join returns the key of name, which must be a single path segment.
func (c *remoteContainer) join(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", errors.New("playback: invalid object name")
	}
	return path.Join(c.prefix, name), nil
}

func (c *remoteContainer) Open(_ context.Context, name string) (storage.Container, error) {
	key, err := c.join(name)
	if err != nil {
		return nil, err
	}
	return &remoteContainer{prefix: key, fetch: c.fetch}, nil
}

func (c *remoteContainer) New(context.Context, string) (storage.Container, error) {
	return nil, errReadOnly
}

func (c *remoteContainer) SubContainer(ctx context.Context, name string, _ ...storage.Option) (storage.Container, error) {
	return c.Open(ctx, name)
}

func (c *remoteContainer) Create(context.Context, string) (storage.File, error) {
	return nil, errReadOnly
}

func (c *remoteContainer) OpenFile(ctx context.Context, name string, _ ...storage.Option) (storage.File, error) {
	key, err := c.join(name)
	if err != nil {
		return nil, err
	}
	r, err := c.fetch(ctx, key)
	if err != nil {
		return nil, err
	}
	return &remoteFile{r: r, left: MaxObjectSize}, nil
}

func (c *remoteContainer) Close() error { return nil }

type remoteFile struct {
	r    io.ReadCloser
	left int64
}

func (f *remoteFile) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if f.left -= int64(n); f.left < 0 {
		return 0, errTooLarge
	}
	return n, err
}

func (f *remoteFile) Close() error               { return f.r.Close() }
func (f *remoteFile) Stat() (fs.FileInfo, error) { return nil, errReadOnly }
func (f *remoteFile) Write([]byte) (int, error)  { return 0, errReadOnly }
func (f *remoteFile) WriteString(string) (int, error) {
	return 0, errReadOnly
}
func (f *remoteFile) WriteAndClose([]byte) (int, error) { return 0, errReadOnly }
