// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheck(t *testing.T) {
	t.Parallel()
	name, err := Check([]byte{0x03, 's'})
	assert.NoError(t, err)
	assert.Equal(t, "query", name)

	// change user, shutdown, process kill, binlog dump, register replica,
	// binlog dump GTID, clone, unknown.
	for _, c := range []byte{0x11, 0x08, 0x0c, 0x12, 0x15, 0x1e, 0x20, 0xee, 0x00} {
		_, err := Check([]byte{c})
		assert.ErrorIs(t, err, ErrRefused, c)
	}
	_, err = Check(nil)
	assert.ErrorIs(t, err, ErrMalformed)

	assert.True(t, IsLocalInfileRequest([]byte{0xfb, '/'}))
	assert.False(t, IsLocalInfileRequest([]byte{0x00}))
	assert.False(t, IsLocalInfileRequest(nil))
}
