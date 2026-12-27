// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package mfastore

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/mfa/attempts"
	"github.com/paktek123/hadd/internal/auth/mfa/totp"
	"github.com/paktek123/hadd/internal/auth/password"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testRepo(t *testing.T) (*Repository, string, *db.Db, *kms.Kms, string) {
	t.Helper()
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	root := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, root)
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, root))
	am := password.TestAuthMethod(t, conn, org.PublicId)
	acct := password.TestAccount(t, conn, am.PublicId, "alice")
	r, err := NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	return r, acct.PublicId, rw, kmsCache, org.PublicId
}

func TestRepository(t *testing.T) {
	ctx := context.Background()
	r, acct, rw, kmsCache, scopeId := testRepo(t)
	now := time.Unix(1_800_000_000, 0)
	r.clock = func() time.Time { return now }
	codeAt := func(secret []byte) string {
		c, err := totp.Code(secret, now)
		require.NoError(t, err)
		return c
	}

	_, err := r.StartEnrolment(ctx, "apw_nobody0000")
	require.Error(t, err)
	old, err := r.StartEnrolment(ctx, acct)
	require.NoError(t, err)
	secret, err := r.StartEnrolment(ctx, acct)
	require.NoError(t, err)
	assert.NotEqual(t, old, secret)

	enrolled, err := r.Enrolled(ctx, acct)
	require.NoError(t, err)
	assert.False(t, enrolled)
	assert.ErrorIs(t, r.VerifyCode(ctx, acct, codeAt(secret)), ErrInvalidCode, "unconfirmed factor")
	_, err = r.Confirm(ctx, acct, codeAt(old))
	assert.ErrorIs(t, err, ErrInvalidCode)

	codes, err := r.Confirm(ctx, acct, codeAt(secret))
	require.NoError(t, err)
	require.Len(t, codes, 10)
	enrolled, err = r.Enrolled(ctx, acct)
	require.NoError(t, err)
	assert.True(t, enrolled)
	_, err = r.StartEnrolment(ctx, acct)
	assert.ErrorIs(t, err, ErrAlreadyEnrolled)

	// The code used to confirm cannot be used again; the next one can, once.
	assert.ErrorIs(t, r.VerifyCode(ctx, acct, codeAt(secret)), ErrInvalidCode)
	now = now.Add(totp.Period)
	require.NoError(t, r.VerifyCode(ctx, acct, codeAt(secret)))
	assert.ErrorIs(t, r.VerifyCode(ctx, acct, codeAt(secret)), ErrInvalidCode)

	require.NoError(t, r.UseRecoveryCode(ctx, acct, codes[0]))
	assert.ErrorIs(t, r.UseRecoveryCode(ctx, acct, codes[0]), ErrInvalidCode)

	exp := now.Add(time.Minute)
	require.NoError(t, r.UseChallenge(ctx, acct, "token-1", exp))
	assert.ErrorIs(t, r.UseChallenge(ctx, acct, "token-1", exp), ErrInvalidCode)
	assert.ErrorIs(t, r.UseChallenge(ctx, acct, "token-2", now), ErrInvalidCode)

	// Rewrapping keeps the secret readable.
	require.NoError(t, kmsCache.RotateKeys(ctx, scopeId))
	rows, err := rw.Query(ctx, `select key_id from auth_password_mfa_totp`, nil)
	require.NoError(t, err)
	require.True(t, rows.Next())
	var oldKey string
	require.NoError(t, rows.Scan(&oldKey))
	require.NoError(t, rows.Close())
	require.NoError(t, totpRewrapFn(ctx, oldKey, scopeId, rw, rw, kmsCache))
	now = now.Add(totp.Period)
	require.NoError(t, r.VerifyCode(ctx, acct, codeAt(secret)))

	// Five failures lock out codes and recovery codes alike.
	for range attempts.MaxFailures {
		assert.ErrorIs(t, r.VerifyCode(ctx, acct, "000000x"), ErrInvalidCode)
	}
	now = now.Add(totp.Period)
	assert.ErrorIs(t, r.VerifyCode(ctx, acct, codeAt(secret)), ErrInvalidCode)
	assert.ErrorIs(t, r.UseRecoveryCode(ctx, acct, codes[1]), ErrInvalidCode)
	now = now.Add(attempts.LockDuration)
	require.NoError(t, r.UseRecoveryCode(ctx, acct, codes[1]))

	removed, err := r.Remove(ctx, acct)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.ErrorIs(t, r.UseRecoveryCode(ctx, acct, codes[2]), ErrInvalidCode)
	removed, err = r.Remove(ctx, acct)
	require.NoError(t, err)
	assert.False(t, removed)
}

func TestRepository_ConcurrentUseOfOneCode(t *testing.T) {
	ctx := context.Background()
	r, acct, _, _, _ := testRepo(t)
	now := time.Unix(1_800_000_000, 0)
	r.clock = func() time.Time { return now }
	secret, err := r.StartEnrolment(ctx, acct)
	require.NoError(t, err)
	code, err := totp.Code(secret, now)
	require.NoError(t, err)
	_, err = r.Confirm(ctx, acct, code)
	require.NoError(t, err)
	now = now.Add(totp.Period)
	code, err = totp.Code(secret, now)
	require.NoError(t, err)

	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r.VerifyCode(ctx, acct, code) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load())
}
