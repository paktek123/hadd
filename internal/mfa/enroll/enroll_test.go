// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package enroll

import (
	"bytes"
	"encoding/base32"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecret(t *testing.T) {
	a, err := NewSecret()
	require.NoError(t, err)
	b, err := NewSecret()
	require.NoError(t, err)
	assert.Len(t, a, SecretBytes)
	assert.NotEqual(t, a, b)
	_, err = newSecret(bytes.NewReader([]byte("short")))
	assert.Error(t, err)
}

func TestURI(t *testing.T) {
	secret := []byte("12345678901234567890")
	got, err := URI(secret, "Example Co", "alice@example.com")
	require.NoError(t, err)
	u, err := url.Parse(got)
	require.NoError(t, err)
	assert.Equal(t, "otpauth", u.Scheme)
	assert.Equal(t, "totp", u.Host)
	assert.Equal(t, "/Example Co:alice@example.com", u.Path)
	assert.Equal(t, "Example Co", u.Query().Get("issuer"))
	dec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	require.NoError(t, err)
	assert.Equal(t, secret, dec)
	assert.NotContains(t, got, "+")

	for _, bad := range []string{"", "a:b", "a\nb", "a\u202eb", strings.Repeat("a", 256)} {
		_, err := URI(secret, bad, "alice")
		assert.ErrorIs(t, err, ErrInvalidLabel)
		_, err = URI(secret, "Example", bad)
		assert.ErrorIs(t, err, ErrInvalidLabel)
	}
	_, err = URI([]byte("short"), "Example", "alice")
	assert.ErrorIs(t, err, ErrInvalidSecret)
}
