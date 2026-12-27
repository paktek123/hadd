// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cancel

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistry(t *testing.T) {
	t.Parallel()
	var r Registry
	secret := []byte{1, 2, 3, 4}
	k, remove, err := r.Register("s_one", ServerKey{ProcessID: 42, SecretKey: secret})
	require.NoError(t, err)
	secret[0] = 9 // the registry keeps its own copy

	msg, ok := r.Request("s_one", k)
	require.True(t, ok)
	assert.Equal(t, []byte{0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e, 0, 0, 0, 42, 1, 2, 3, 4}, msg)

	_, ok = r.Request("s_two", k)
	assert.False(t, ok, "another session")
	_, ok = r.Request("s_one", ClientKey{ProcessID: k.ProcessID, SecretKey: k.SecretKey + 1})
	assert.False(t, ok, "wrong secret")

	remove()
	remove()
	_, ok = r.Request("s_one", k)
	assert.False(t, ok, "removed")

	for _, bad := range []struct {
		session string
		key     ServerKey
	}{{"", ServerKey{SecretKey: []byte{1}}}, {"s", ServerKey{}}, {"s", ServerKey{SecretKey: make([]byte, 257)}}} {
		_, _, err := r.Register(bad.session, bad.key)
		assert.ErrorIs(t, err, ErrRefused)
	}
}
