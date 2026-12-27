// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package mfastore

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/mfa/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository_NewRecoveryCodes(t *testing.T) {
	ctx := context.Background()
	r, acct, _, _, _ := testRepo(t)
	now := time.Unix(1_800_000_000, 0)
	r.clock = func() time.Time { return now }
	secret, err := r.StartEnrolment(ctx, acct)
	require.NoError(t, err)
	codeNow := func() string {
		c, err := totp.Code(secret, now)
		require.NoError(t, err)
		return c
	}
	_, err = r.NewRecoveryCodes(ctx, acct, codeNow())
	assert.ErrorIs(t, err, ErrInvalidCode, "unconfirmed factor")
	old, err := r.Confirm(ctx, acct, codeNow())
	require.NoError(t, err)
	require.NoError(t, r.UseRecoveryCode(ctx, acct, old[0]))
	n, err := r.RecoveryCodesLeft(ctx, acct)
	require.NoError(t, err)
	assert.Equal(t, len(old)-1, n)

	now = now.Add(totp.Period)
	_, err = r.NewRecoveryCodes(ctx, acct, "wrong!")
	assert.ErrorIs(t, err, ErrInvalidCode)
	n, err = r.RecoveryCodesLeft(ctx, acct)
	require.NoError(t, err)
	assert.Equal(t, len(old)-1, n, "old codes are kept")

	fresh, err := r.NewRecoveryCodes(ctx, acct, codeNow())
	require.NoError(t, err)
	n, err = r.RecoveryCodesLeft(ctx, acct)
	require.NoError(t, err)
	assert.Equal(t, len(fresh), n)
	assert.ErrorIs(t, r.UseRecoveryCode(ctx, acct, old[1]), ErrInvalidCode)
	require.NoError(t, r.UseRecoveryCode(ctx, acct, fresh[0]))
	_, err = r.NewRecoveryCodes(ctx, acct, codeNow())
	assert.ErrorIs(t, err, ErrInvalidCode, "the code was used up")
}
