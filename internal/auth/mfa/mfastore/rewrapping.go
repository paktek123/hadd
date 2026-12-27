// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package mfastore

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
)

const totpTableName = "auth_password_mfa_totp"

func init() {
	kms.RegisterTableRewrapFn(totpTableName, totpRewrapFn)
}

// totpRewrapFn re-encrypts the secrets held under a data key version that is
// about to be destroyed.
func totpRewrapFn(ctx context.Context, dataKeyVersionId, scopeId string, reader db.Reader, writer db.Writer, kmsRepo kms.GetWrapperer) error {
	const op = "mfastore.totpRewrapFn"
	if dataKeyVersionId == "" || scopeId == "" || reader == nil || writer == nil || kmsRepo == nil {
		return errors.New(ctx, errors.InvalidParameter, op, "missing parameter")
	}
	rows, err := reader.Query(ctx, `select account_id, ct_secret from auth_password_mfa_totp where key_id = ?`, []any{dataKeyVersionId})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	type row struct {
		accountId string
		ct        []byte
	}
	var all []row
	for rows.Next() {
		var v row
		if err := rows.Scan(&v.accountId, &v.ct); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		all = append(all, v)
	}
	if err := rows.Err(); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	wrapper, err := kmsRepo.GetWrapper(ctx, scopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	for _, v := range all {
		secret, err := open(ctx, wrapper, v.accountId, v.ct)
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		ct, keyId, err := seal(ctx, wrapper, v.accountId, secret)
		clear(secret)
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		// Match the old ciphertext so a concurrent re-enrolment is not undone.
		if _, err := writer.Exec(ctx, `update auth_password_mfa_totp set ct_secret = ?, key_id = ? where account_id = ? and ct_secret = ?`,
			[]any{ct, keyId, v.accountId, v.ct}); err != nil {
			return errors.Wrap(ctx, err, op)
		}
	}
	return nil
}
