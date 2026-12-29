// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ldap

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/oplog"
)

// SetAccountFullName sets the full name of an account and returns the number of
// accounts changed. It is for provisioning: UpdateAccount does not change the
// full name, which otherwise comes from the identity provider at sign-in.
func (r *Repository) SetAccountFullName(ctx context.Context, withPublicId, fullName string) (int, error) {
	const op = "ldap.(Repository).SetAccountFullName"
	if withPublicId == "" || fullName == "" {
		return 0, errors.New(ctx, errors.InvalidParameter, op, "account id and full name are required")
	}
	a, err := r.LookupAccount(ctx, withPublicId)
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	if a == nil {
		return 0, errors.New(ctx, errors.RecordNotFound, op, "account not found")
	}
	wrapper, err := r.kms.GetWrapper(ctx, a.ScopeId, kms.KeyPurposeOplog)
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	md, err := a.oplog(ctx, oplog.OpType_OP_TYPE_UPDATE)
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	a.FullName = fullName
	version := a.Version
	var rows int
	_, err = r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{},
		func(_ db.Reader, w db.Writer) error {
			var err error
			rows, err = w.Update(ctx, a.clone(), []string{"FullName"}, nil, db.WithOplog(wrapper, md), db.WithVersion(&version))
			return err
		},
	)
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	return rows, nil
}
