// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package totp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The RFC 6238 appendix B SHA-1 secret and codes (last six digits).
var rfcSecret = []byte("12345678901234567890")

func TestCode_RFCVectors(t *testing.T) {
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		got, err := Code(rfcSecret, time.Unix(unix, 0))
		require.NoError(t, err)
		assert.Equal(t, want, got, unix)
	}
}

func TestVerify(t *testing.T) {
	now := time.Unix(1111111111, 0)
	code := func(d time.Duration) string {
		c, err := Code(rfcSecret, now.Add(d))
		require.NoError(t, err)
		return c
	}
	for _, d := range []time.Duration{-Period, 0, Period} {
		_, err := Verify(rfcSecret, code(d), now, 0)
		assert.NoError(t, err, d)
	}
	for _, c := range []string{code(-2 * Period), code(2 * Period), "", "12345", "1234567", "abcdef"} {
		_, err := Verify(rfcSecret, c, now, 0)
		assert.ErrorIs(t, err, ErrInvalidCode, c)
	}
	used, err := Verify(rfcSecret, code(0), now, 0)
	require.NoError(t, err)
	_, err = Verify(rfcSecret, code(0), now, used)
	assert.ErrorIs(t, err, ErrInvalidCode, "replay")
	_, err = Verify(rfcSecret, code(-Period), now, used)
	assert.ErrorIs(t, err, ErrInvalidCode, "earlier step")
	_, err = Verify(rfcSecret, code(Period), now, used)
	assert.NoError(t, err)
	_, err = Verify([]byte("short"), code(0), now, 0)
	assert.ErrorIs(t, err, ErrInvalidSecret)
}

func TestNewSecretAndURI(t *testing.T) {
	a, err := NewSecret()
	require.NoError(t, err)
	b, err := NewSecret()
	require.NoError(t, err)
	assert.Len(t, a, SecretLength)
	assert.NotEqual(t, a, b)

	u, err := ProvisioningURI(rfcSecret, "hadd dev", "alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, "otpauth://totp/hadd%20dev:alice@example.com?algorithm=SHA1&digits=6&issuer=hadd%20dev&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", u)
	for _, bad := range [][2]string{{"", "a"}, {"i", ""}, {"a:b", "c"}, {"a", "b:c"}} {
		_, err := ProvisioningURI(rfcSecret, bad[0], bad[1])
		assert.Error(t, err)
	}
	_, err = ProvisioningURI(nil, "i", "a")
	assert.ErrorIs(t, err, ErrInvalidSecret)
}
