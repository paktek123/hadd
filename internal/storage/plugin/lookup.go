// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/storage/storagebucketcredential/managedsecret"
)

// LookupStorageBucket returns the storage bucket with the given public id. It
// never returns the secret; use LookupStorageBucketSecret for that. A missing
// id is an error, and the error carries only the id.
func (r *Repository) LookupStorageBucket(ctx context.Context, id string) (*StorageBucket, error) {
	const op = "plugin.(Repository).LookupStorageBucket"
	if id == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing storage bucket id")
	}
	sb := allocStorageBucket()
	sb.PublicId = id
	if err := r.reader.LookupById(ctx, sb); err != nil {
		if errors.IsNotFoundError(err) {
			return nil, errors.New(ctx, errors.RecordNotFound, op, "storage bucket not found: "+id)
		}
		return nil, errors.New(ctx, errors.Internal, op, "storage bucket lookup failed: "+id)
	}
	return sb, nil
}

// LookupStorageBucketSecret returns the decrypted secret of the storage bucket
// with the given public id, decrypted through the scope's database KMS
// wrapper. It fails closed: an unknown bucket, a bucket without a stored secret,
// a missing wrapper and a decrypt failure each return a fixed error that names
// only the bucket id, never an empty secret.
func (r *Repository) LookupStorageBucketSecret(ctx context.Context, id string) (BucketSecret, error) {
	const op = "plugin.(Repository).LookupStorageBucketSecret"
	sb, err := r.LookupStorageBucket(ctx, id)
	if err != nil {
		return BucketSecret{}, err
	}
	var creds []*managedsecret.StorageBucketCredential
	if err := r.reader.SearchWhere(ctx, &creds, "storage_bucket_id = ?", []any{id}, db.WithLimit(2)); err != nil {
		return BucketSecret{}, errors.New(ctx, errors.Internal, op, "storage bucket secret lookup failed: "+id)
	}
	// Zero rows (no secret) and more than one row are both treated as not found so the lookup fails closed.
	if len(creds) != 1 || len(creds[0].CtSecrets) == 0 {
		return BucketSecret{}, errors.New(ctx, errors.RecordNotFound, op, "storage bucket secret not found: "+id)
	}
	wrapper, err := r.kms.GetWrapper(ctx, sb.ScopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return BucketSecret{}, errors.New(ctx, errors.Internal, op, "storage bucket secret unavailable: "+id)
	}
	if err := creds[0].Decrypt(ctx, wrapper); err != nil || len(creds[0].Secrets) == 0 {
		return BucketSecret{}, errors.New(ctx, errors.Decrypt, op, "storage bucket secret unavailable: "+id)
	}
	s := NewBucketSecret(creds[0].Secrets)
	for i := range creds[0].Secrets {
		creds[0].Secrets[i] = 0
	}
	return s, nil
}
