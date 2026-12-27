// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package mfastore

import (
	"context"
	"time"

	"github.com/paktek123/hadd/internal/auth/mfa/recovery"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// RecoveryCodesLeft returns how many unused recovery codes the account has, so
// that its owner can be told to make new ones.
func (r *Repository) RecoveryCodesLeft(ctx context.Context, accountId string) (int, error) {
	const op = "mfastore.(Repository).RecoveryCodesLeft"
	if accountId == "" {
		return 0, errors.New(ctx, errors.InvalidParameter, op, "missing account id")
	}
	rows, err := r.reader.Query(ctx, `select count(*) from auth_password_mfa_recovery_code where account_id = ?`, []any{accountId})
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var n int
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	return n, nil
}

// NewRecoveryCodes replaces every recovery code of the account and returns the
// new ones, to be shown once. It needs a current TOTP code, which is used up,
// so an auth token alone cannot mint a way round the factor. A wrong code
// counts towards the lockout and keeps the old codes.
func (r *Repository) NewRecoveryCodes(ctx context.Context, accountId, code string) ([]string, error) {
	const op = "mfastore.(Repository).NewRecoveryCodes"
	codes, hashes, err := recovery.New()
	if err != nil {
		return nil, errors.New(ctx, errors.GenKey, op, "could not generate recovery codes")
	}
	err = r.attempt(ctx, accountId, true, func(w db.Writer, f *factor, now time.Time) (bool, error) {
		ok, err := r.checkTOTP(ctx, w, f, accountId, code, now)
		if err != nil || !ok {
			return false, err
		}
		if _, err := w.Exec(ctx, `delete from auth_password_mfa_recovery_code where account_id = ?`, []any{accountId}); err != nil {
			return false, err
		}
		for _, h := range hashes {
			if _, err := w.Exec(ctx, `insert into auth_password_mfa_recovery_code (account_id, code_hash) values (?, ?)`, []any{accountId, h}); err != nil {
				return false, err
			}
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}
