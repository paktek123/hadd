// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package paramstore

import (
	"context"
	"database/sql"

	"github.com/hashicorp/go-kms-wrapping/v2/extras/structwrapping"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/util"
)

const tableName = "runbook_run_parameter"

func init() {
	kms.RegisterTableRewrapFn(tableName, rewrapFn)
}

const (
	byKeyQuery = `select approval_id, ct_parameters from runbook_run_parameter where key_id = @old`

	// The old key in the condition leaves a row that was rewrapped meanwhile.
	rewrapQuery = `
update runbook_run_parameter set ct_parameters = @ct, key_id = @key
 where approval_id = @approval and key_id = @old`
)

// rewrapFn encrypts the rows of one data key version with the current one.
func rewrapFn(ctx context.Context, dataKeyVersionId, scopeId string, reader db.Reader, writer db.Writer, kmsRepo kms.GetWrapperer) error {
	const op = "paramstore.rewrapFn"
	if dataKeyVersionId == "" || scopeId == "" || util.IsNil(reader) || util.IsNil(writer) || util.IsNil(kmsRepo) {
		return errors.New(ctx, errors.InvalidParameter, op, "missing data key version id, scope id, database or kms")
	}
	repo := &Repository{reader: reader, writer: writer, kms: kmsRepo}
	type row struct {
		approvalId string
		ct         []byte
	}
	var found []row
	rows, err := reader.Query(ctx, byKeyQuery, []any{sql.Named("old", dataKeyVersionId)})
	if err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("failed to query rows that need rewrapping"))
	}
	defer rows.Close()
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.approvalId, &r.ct); err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("failed to read a row that needs rewrapping"))
		}
		found = append(found, r)
	}
	if err := rows.Err(); err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("failed to read rows that need rewrapping"))
	}
	if len(found) == 0 {
		return nil
	}
	old, err := kmsRepo.GetWrapper(ctx, scopeId, kms.KeyPurposeDatabase, kms.WithKeyId(dataKeyVersionId))
	if err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("failed to fetch the old kms wrapper"))
	}
	current, keyId, err := repo.wrapper(ctx, scopeId)
	if err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("failed to fetch the current kms wrapper"))
	}
	for _, r := range found {
		env := &envelope{CtParameters: r.ct}
		if err := structwrapping.UnwrapStruct(ctx, old, env); err != nil {
			return errors.New(ctx, errors.Decrypt, op, "failed to decrypt run parameters")
		}
		env.CtParameters = nil
		err := structwrapping.WrapStruct(ctx, current, env)
		clear(env.Parameters)
		if err != nil {
			return errors.New(ctx, errors.Encrypt, op, "failed to encrypt run parameters")
		}
		if _, err := writer.Exec(ctx, rewrapQuery, []any{
			sql.Named("ct", env.CtParameters), sql.Named("key", keyId),
			sql.Named("approval", r.approvalId), sql.Named("old", dataKeyVersionId),
		}); err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("failed to update a rewrapped row"))
		}
	}
	return nil
}
