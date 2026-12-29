// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package gitfetch

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
)

// limitTransport stops reading once the server has sent more than left bytes
// over all requests of one fetch, and binds every request to ctx.
type limitTransport struct {
	next     http.RoundTripper
	ctx      context.Context
	left     int64
	exceeded atomic.Bool
}

func (t *limitTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.next.RoundTrip(r.WithContext(t.ctx))
	if err != nil {
		return nil, err
	}
	res.Body = &limitBody{ReadCloser: res.Body, t: t}
	return res, nil
}

// err returns ErrTooLarge when the download limit caused the failure.
func (t *limitTransport) err(otherwise error) error {
	if t.exceeded.Load() {
		return ErrTooLarge
	}
	return otherwise
}

type limitBody struct {
	io.ReadCloser
	t *limitTransport
}

func (b *limitBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if atomic.AddInt64(&b.t.left, -int64(n)) < 0 {
		b.t.exceeded.Store(true)
		return 0, ErrTooLarge
	}
	return n, err
}

// budget counts inflated bytes and fails once they pass the limit.
type budget struct {
	left int64
	keep *bytes.Buffer // set for delta objects, to read their result size
}

func (b *budget) Write(p []byte) (int, error) {
	b.left -= int64(len(p))
	if b.left < 0 {
		return 0, ErrTooLarge
	}
	if b.keep != nil {
		b.keep.Write(p)
	}
	return len(p), nil
}

// checkSizes inflates every object of the pack within MaxInflated before the
// pack is parsed, counting what each delta expands to, so that a small download
// cannot exhaust memory.
func checkSizes(pack []byte) error {
	s := packfile.NewScanner(bytes.NewReader(pack))
	_, count, err := s.Header()
	if err != nil {
		return ErrFetch
	}
	total := &budget{left: MaxInflated}
	for range count {
		h, err := s.NextObjectHeader()
		if err != nil {
			return ErrFetch
		}
		total.keep = nil
		if h.Type == plumbing.OFSDeltaObject || h.Type == plumbing.REFDeltaObject {
			total.keep = &bytes.Buffer{}
		}
		if _, _, err := s.NextObject(total); err != nil {
			if total.left < 0 {
				return ErrTooLarge
			}
			return ErrFetch
		}
		if total.keep == nil {
			continue
		}
		// A delta starts with the size of its base and of its result.
		delta := total.keep.Bytes()
		_, n := binary.Uvarint(delta)
		if n <= 0 {
			return ErrFetch
		}
		size, m := binary.Uvarint(delta[n:])
		if m <= 0 {
			return ErrFetch
		}
		if size > uint64(MaxInflated) || int64(size) > total.left {
			return ErrTooLarge
		}
		total.left -= int64(size)
	}
	return nil
}

type commit struct {
	store *memory.Storage
	tree  *object.Tree
}

func readPack(r io.Reader, want plumbing.Hash) (*commit, error) {
	pack, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if err := checkSizes(pack); err != nil {
		return nil, err
	}
	store := memory.NewStorage()
	if err := packfile.UpdateObjectStorage(store, bytes.NewReader(pack)); err != nil {
		return nil, ErrFetch
	}
	// The object ids are computed from the received bytes, so finding the
	// wanted id means this is that commit.
	c, err := object.GetCommit(store, want)
	if err != nil {
		return nil, ErrFetch
	}
	tree, err := c.Tree()
	if err != nil {
		return nil, ErrFetch
	}
	return &commit{store: store, tree: tree}, nil
}

// entries counts every entry of the tree and refuses submodules anywhere.
func (c *commit) entries(limit int) (int, error) {
	n := 0
	var walk func(t *object.Tree, depth int) error
	walk = func(t *object.Tree, depth int) error {
		if depth > 64 {
			return ErrContent
		}
		for _, e := range t.Entries {
			if n++; n > limit || e.Mode == filemode.Submodule {
				return ErrContent
			}
			if e.Mode != filemode.Dir {
				continue
			}
			sub, err := object.GetTree(c.store, e.Hash)
			if err != nil {
				return ErrContent
			}
			if err := walk(sub, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(c.tree, 0); err != nil {
		return 0, err
	}
	return n, nil
}

// file returns a regular file. Every part before the last must be a directory,
// so a link is never followed.
func (c *commit) file(path string, maxBytes int64) ([]byte, error) {
	if _, err := c.entries(maxTreeEntries); err != nil {
		return nil, err
	}
	tree := c.tree
	parts := strings.Split(path, "/")
	for i, part := range parts {
		var found *object.TreeEntry
		for j := range tree.Entries {
			if tree.Entries[j].Name == part {
				if found != nil {
					return nil, ErrContent
				}
				found = &tree.Entries[j]
			}
		}
		if found == nil {
			return nil, ErrContent
		}
		if i < len(parts)-1 {
			if found.Mode != filemode.Dir {
				return nil, ErrContent
			}
			sub, err := object.GetTree(c.store, found.Hash)
			if err != nil {
				return nil, ErrContent
			}
			tree = sub
			continue
		}
		if found.Mode != filemode.Regular && found.Mode != filemode.Executable {
			return nil, ErrContent
		}
		blob, err := object.GetBlob(c.store, found.Hash)
		if err != nil {
			return nil, ErrContent
		}
		if blob.Size > maxBytes {
			return nil, ErrTooLarge
		}
		r, err := blob.Reader()
		if err != nil {
			return nil, ErrContent
		}
		defer r.Close()
		b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
		if err != nil || int64(len(b)) > maxBytes {
			return nil, ErrContent
		}
		return b, nil
	}
	return nil, ErrContent
}

// walkHistory reads a pack of commits and reports whether want is tip or one of
// its ancestors.
func walkHistory(r io.Reader, tip, want plumbing.Hash) error {
	pack, err := io.ReadAll(r)
	if err != nil {
		return ErrFetch
	}
	if err := checkSizes(pack); err != nil {
		return err
	}
	store := memory.NewStorage()
	if err := packfile.UpdateObjectStorage(store, bytes.NewReader(pack)); err != nil {
		return ErrFetch
	}
	seen := map[plumbing.Hash]bool{tip: true}
	for next := []plumbing.Hash{tip}; len(next) > 0; {
		h := next[len(next)-1]
		next = next[:len(next)-1]
		if h == want {
			return nil
		}
		// A parent the server did not send ends that line of history.
		c, err := object.GetCommit(store, h)
		if err != nil {
			continue
		}
		for _, p := range c.ParentHashes {
			if !seen[p] {
				seen[p] = true
				next = append(next, p)
			}
		}
	}
	return ErrUnreachable
}
