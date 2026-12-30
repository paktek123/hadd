// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package bsr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/bsr/internal/checksum"
	"github.com/paktek123/hadd/internal/bsr/internal/fstest"
	"github.com/paktek123/hadd/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shortReads gives files that return a few bytes at a time, as a file read
// from a storage plugin does.
type shortReads struct{ storage.Container }

func (s shortReads) OpenFile(ctx context.Context, name string, o ...storage.Option) (storage.File, error) {
	f, err := s.Container.OpenFile(ctx, name, o...)
	return shortFile{f}, err
}

type shortFile struct{ storage.File }

func (f shortFile) Read(p []byte) (int, error) { return f.File.Read(p[:min(len(p), 8)]) }

// The checksum of a JSON file covers all of it, also when the JSON value ends
// where one read of the decoder does, before the newline that follows it.
func TestDecodeJsonFile_AnyLength(t *testing.T) {
	ctx := context.Background()
	type doc struct{ V string }
	for _, size := range []int{15, 16, 17, 100, 160, 511, 512, 513, 1536, 3584} {
		for _, short := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d short reads %t", size, short), func(t *testing.T) {
				fs := &fstest.MemFS{}
				dir, err := fs.New(ctx, "c")
				require.NoError(t, err)
				value := strings.Repeat("a", size-len(`{"V":""}`))
				content, err := json.Marshal(doc{V: value})
				require.NoError(t, err)
				require.Len(t, content, size)
				content = append(content, '\n')

				f, err := dir.Create(ctx, "doc.json")
				require.NoError(t, err)
				_, err = f.WriteAndClose(content)
				require.NoError(t, err)

				sum := sha256.Sum256(content)
				if short {
					dir = shortReads{dir}
				}
				c := &container{container: dir, shaSums: checksum.Sha256Sums{"doc.json": []byte(hex.EncodeToString(sum[:]))}}
				var got doc
				require.NoError(t, c.decodeJsonFile(ctx, "doc.json", &got))
				assert.Equal(t, value, got.V)
			})
		}
	}
}
