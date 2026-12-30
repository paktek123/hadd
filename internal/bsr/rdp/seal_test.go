// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rdp_test

import (
	"bytes"
	"testing"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/bsr/rdp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testKeys(b byte) *kms.Keys {
	return &kms.Keys{BsrKey: &wrapping.KeyInfo{Key: bytes.Repeat([]byte{b}, 32)}}
}

func TestCipher(t *testing.T) {
	c, err := rdp.NewCipher(testKeys(1), "s_1", "sc_1")
	require.NoError(t, err)
	packet := []byte("a typed password")

	data, err := c.Seal(bsr.Inbound, 3, packet)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "password")
	again, err := c.Seal(bsr.Inbound, 3, packet)
	require.NoError(t, err)
	assert.NotEqual(t, data, again, "every chunk needs its own nonce")

	got, err := c.Open(bsr.Inbound, 3, data)
	require.NoError(t, err)
	assert.Equal(t, packet, got)

	_, err = c.Open(bsr.Outbound, 3, data)
	assert.ErrorIs(t, err, rdp.ErrSealed)
	_, err = c.Open(bsr.Inbound, 4, data)
	assert.ErrorIs(t, err, rdp.ErrSealed)
	for _, other := range []struct {
		key        byte
		sess, conn string
	}{{2, "s_1", "sc_1"}, {1, "s_2", "sc_1"}, {1, "s_1", "sc_2"}} {
		o, err := rdp.NewCipher(testKeys(other.key), other.sess, other.conn)
		require.NoError(t, err)
		_, err = o.Open(bsr.Inbound, 3, data)
		assert.ErrorIs(t, err, rdp.ErrSealed)
	}
	changed := bytes.Clone(data)
	changed[len(changed)-1] ^= 1
	_, err = c.Open(bsr.Inbound, 3, changed)
	assert.ErrorIs(t, err, rdp.ErrSealed)
	_, err = c.Open(bsr.Inbound, 3, data[:10])
	assert.ErrorIs(t, err, rdp.ErrSealed)

	longest, err := c.Seal(bsr.Outbound, 0, make([]byte, rdp.MaxPlaintextSize))
	require.NoError(t, err)
	assert.Len(t, longest, rdp.MaxPacketSize)
	_, err = c.Seal(bsr.Outbound, 0, make([]byte, rdp.MaxPlaintextSize+1))
	assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
	_, err = c.Seal(bsr.Outbound, 0, nil)
	assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
}

func TestNewCipherNeedsKey(t *testing.T) {
	for _, k := range []*kms.Keys{nil, {}, {BsrKey: &wrapping.KeyInfo{Key: []byte("short")}}} {
		_, err := rdp.NewCipher(k, "s_1", "sc_1")
		assert.ErrorIs(t, err, rdp.ErrSealKey)
	}
	_, err := rdp.NewCipher(testKeys(1), "", "sc_1")
	assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
}
