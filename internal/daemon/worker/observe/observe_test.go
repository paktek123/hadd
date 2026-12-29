// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"bytes"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func drain(o *Observer) []byte {
	var out []byte
	for c := range o.C() {
		out = append(out, c...)
	}
	return out
}

func TestBroadcaster(t *testing.T) {
	t.Run("observers get copies", func(t *testing.T) {
		b := New()
		o1, err := b.Subscribe()
		require.NoError(t, err)
		o2, err := b.Subscribe()
		require.NoError(t, err)
		buf := []byte("hello")
		n, err := b.Write(buf)
		require.NoError(t, err)
		assert.Equal(t, 5, n)
		copy(buf, "xxxxx")
		require.NoError(t, b.Close())
		assert.Equal(t, "hello", string(drain(o1)))
		assert.Equal(t, "hello", string(drain(o2)))
		assert.False(t, o1.Lagged())
	})
	t.Run("a slow observer is dropped and never stalls the writer", func(t *testing.T) {
		b := New()
		slow, err := b.Subscribe()
		require.NoError(t, err)
		// Nobody reads: every Write must still return.
		for range DefaultQueueLen + 10 {
			_, err := b.Write([]byte("x"))
			require.NoError(t, err)
		}
		assert.True(t, slow.Lagged())
		assert.Len(t, drain(slow), DefaultQueueLen)
		slow.Close()
	})
	t.Run("large writes are chunked in order", func(t *testing.T) {
		b := New()
		o, err := b.Subscribe()
		require.NoError(t, err)
		in := bytes.Repeat([]byte("abcdefg"), 20000)
		_, err = b.Write(in)
		require.NoError(t, err)
		require.NoError(t, b.Close())
		assert.Equal(t, in, drain(o))
	})
	t.Run("limits and close", func(t *testing.T) {
		b := New()
		var first *Observer
		for i := range DefaultMaxObservers {
			o, err := b.Subscribe()
			require.NoError(t, err)
			if i == 0 {
				first = o
			}
		}
		_, err := b.Subscribe()
		assert.ErrorIs(t, err, ErrTooManyObservers)
		first.Close()
		first.Close()
		_, err = b.Subscribe()
		assert.NoError(t, err)
		require.NoError(t, b.Close())
		_, err = b.Subscribe()
		assert.ErrorIs(t, err, ErrClosed)
		_, err = b.Write([]byte("late"))
		assert.NoError(t, err)
	})
	t.Run("concurrent use", func(t *testing.T) {
		b := New()
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				for range 500 {
					_, _ = b.Write([]byte("data"))
				}
			}()
			go func() {
				defer wg.Done()
				o, err := b.Subscribe()
				if err != nil {
					return
				}
				<-o.C()
				o.Close()
			}()
		}
		// Subscribers may start after the writers finished: Close releases them.
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		for {
			select {
			case <-done:
				return
			default:
				_, _ = b.Write([]byte("tail"))
			}
		}
	})
}

// A writer that tells the watched user about observers writes nothing for a new
// one until it has.
func TestBroadcaster_WriteTold(t *testing.T) {
	b := New()
	told, ok := b.WriteTold(0, []byte("unwatched"))
	assert.True(t, ok)
	assert.Zero(t, told)

	first, err := b.Subscribe()
	require.NoError(t, err)
	told, ok = b.WriteTold(told, []byte("a"))
	assert.False(t, ok)
	assert.Empty(t, first.C())
	told, ok = b.WriteTold(told, []byte("a"))
	assert.True(t, ok)
	assert.Len(t, first.C(), 1)

	second, err := b.Subscribe()
	require.NoError(t, err)
	_, ok = b.WriteTold(told, []byte("b"))
	assert.False(t, ok)
	assert.Empty(t, second.C())
}
