// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package totp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testSecret = []byte("12345678901234567890")

// The SHA1 vectors of RFC 6238 appendix B, shortened to six digits.
func TestCodeRFC6238(t *testing.T) {
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		got, err := Code(testSecret, time.Unix(unix, 0))
		require.NoError(t, err)
		assert.Equal(t, want, got, "t=%d", unix)
	}
}

func TestVerify(t *testing.T) {
	now := time.Unix(1111111111, 0)
	codeAt := func(d time.Duration) string {
		c, err := Code(testSecret, now.Add(d))
		require.NoError(t, err)
		return c
	}
	t.Run("accepts one step of skew", func(t *testing.T) {
		for _, d := range []time.Duration{-Period, 0, Period} {
			_, err := Verify(testSecret, codeAt(d), now, 0)
			assert.NoError(t, err, d)
		}
		for _, d := range []time.Duration{-2 * Period, 2 * Period} {
			_, err := Verify(testSecret, codeAt(d), now, 0)
			assert.ErrorIs(t, err, ErrInvalidCode, d)
		}
	})
	t.Run("a code works once", func(t *testing.T) {
		step, err := Verify(testSecret, codeAt(0), now, 0)
		require.NoError(t, err)
		_, err = Verify(testSecret, codeAt(0), now, step)
		assert.ErrorIs(t, err, ErrInvalidCode)
		// An older code is refused too.
		_, err = Verify(testSecret, codeAt(-Period), now, step)
		assert.ErrorIs(t, err, ErrInvalidCode)
		next, err := Verify(testSecret, codeAt(Period), now.Add(Period), step)
		require.NoError(t, err)
		assert.Greater(t, next, step)
	})
	t.Run("refusals", func(t *testing.T) {
		for _, c := range []string{"", "12345", "1234567", "abcdef"} {
			_, err := Verify(testSecret, c, now, 0)
			assert.ErrorIs(t, err, ErrInvalidCode, c)
		}
		_, err := Verify([]byte("short"), "000000", now, 0)
		assert.ErrorIs(t, err, ErrSecretTooShort)
		_, err = Code([]byte("short"), now)
		assert.ErrorIs(t, err, ErrSecretTooShort)
		_, err = Verify(testSecret, "000000", time.Unix(-100, 0), 0)
		assert.ErrorIs(t, err, ErrInvalidTime)
	})
}
