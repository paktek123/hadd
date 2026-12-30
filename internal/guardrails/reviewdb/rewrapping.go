// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package reviewdb

import (
	"context"
	"database/sql"

	"github.com/hashicorp/go-kms-wrapping/v2/extras/structwrapping"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/util"
)

const tableName = "guardrail_review_command"

func init() {
	kms.RegisterTableRewrapFn(tableName, rewrapCommandFn)
}

const (
	commandsByKeyQuery = `select review_id, ct_command from guardrail_review_command where key_id = @old`

	// The old key in the condition leaves a row that was rewrapped meanwhile.
	rewrapCommandQuery = `
update guardrail_review_command set ct_command = @ct, key_id = @key
 where review_id = @review and key_id = @old`
)

// rewrapCommandFn encrypts the rows of one data key version with the current one.
func rewrapCommandFn(ctx context.Context, dataKeyVersionId, scopeId string, reader db.Reader, writer db.Writer, kmsRepo kms.GetWrapperer) error {
	const op = "reviewdb.rewrapCommandFn"
	if dataKeyVersionId == "" || scopeId == "" || util.IsNil(reader) || util.IsNil(writer) || util.IsNil(kmsRepo) {
		return errors.New(ctx, errors.InvalidParameter, op, "missing data key version id, scope id, database or kms")
	}
	repo := &CommandStore{reader: reader, writer: writer, kms: kmsRepo}
	type row struct {
		reviewId string
		ct       []byte
	}
	var found []row
	rows, err := reader.Query(ctx, commandsByKeyQuery, []any{sql.Named("old", dataKeyVersionId)})
	if err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("failed to query rows that need rewrapping"))
	}
	defer rows.Close()
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.reviewId, &r.ct); err != nil {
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
		env := &commandEnvelope{CtCommand: r.ct}
		if err := structwrapping.UnwrapStruct(ctx, old, env); err != nil {
			return errors.New(ctx, errors.Decrypt, op, "failed to decrypt a review command")
		}
		env.CtCommand = nil
		err := structwrapping.WrapStruct(ctx, current, env)
		clear(env.Command)
		if err != nil {
			return errors.New(ctx, errors.Encrypt, op, "failed to encrypt a review command")
		}
		if _, err := writer.Exec(ctx, rewrapCommandQuery, []any{
			sql.Named("ct", env.CtCommand), sql.Named("key", keyId),
			sql.Named("review", r.reviewId), sql.Named("old", dataKeyVersionId),
		}); err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("failed to update a rewrapped row"))
		}
	}
	return nil
}
