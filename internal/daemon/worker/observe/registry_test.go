// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistry(t *testing.T) {
	var r Registry
	_, ok := r.Lookup("s_1")
	assert.False(t, ok)

	first, release1 := r.Join("s_1")
	second, release2 := r.Join("s_1")
	other, release3 := r.Join("s_2")
	assert.Same(t, first, second)
	assert.NotSame(t, first, other)
	o, err := first.Subscribe()
	require.NoError(t, err)

	release1()
	release1() // releasing twice counts once
	got, ok := r.Lookup("s_1")
	require.True(t, ok)
	assert.Same(t, first, got)

	release2()
	release3()
	_, ok = r.Lookup("s_1")
	assert.False(t, ok)
	_, open := <-o.C()
	assert.False(t, open)
	_, err = first.Subscribe()
	assert.ErrorIs(t, err, ErrClosed)
}
