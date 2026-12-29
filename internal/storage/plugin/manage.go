// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/hashicorp/go-bexpr"
	"github.com/hashicorp/go-dbw"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/libs/patchstruct"
	"github.com/paktek123/hadd/internal/oplog"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/paktek123/hadd/internal/storage/storagebucketcredential/managedsecret"
	"github.com/paktek123/hadd/internal/util"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// The field mask paths UpdateStorageBucket accepts.
const (
	nameField         = "Name"
	descriptionField  = "Description"
	workerFilterField = "WorkerFilter"
	attributesField   = "Attributes"
	secretsField      = "Secrets"
)

// ListStorageBuckets returns the storage buckets of the scopes, newest first,
// without their secrets. WithLimit is honoured.
//
// Nothing calls this yet: the storage bucket API is not implemented.
func (r *Repository) ListStorageBuckets(ctx context.Context, scopeIds []string, opt ...Option) ([]*StorageBucket, error) {
	const op = "plugin.(Repository).ListStorageBuckets"
	if len(scopeIds) == 0 {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing scope ids")
	}
	var buckets []*StorageBucket
	dbOpts := []db.Option{db.WithOrder("create_time desc, public_id desc")}
	if l := getOpts(opt...).withLimit; l != 0 {
		dbOpts = append(dbOpts, db.WithLimit(l))
	}
	if err := r.reader.SearchWhere(ctx, &buckets, "scope_id in (?)", []any{scopeIds}, dbOpts...); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return buckets, nil
}

// UpdateStorageBucket changes the fields of fieldMask (Name, Description,
// WorkerFilter, Attributes, Secrets) of the bucket sb.PublicId, which has to be
// at version. Attributes are patched: a null value removes a key. plugins holds
// the storage plugins the controller can call, by plugin id.
//
// A change of attributes or secrets is made only if the plugin accepts it, and
// a secret it returns that differs from the stored one replaces it under a new
// credential id, which is how workers learn of a change. The returned bucket
// carries no secret. Errors from the plugin are not passed on.
//
// Nothing calls this yet: the storage bucket API is not implemented.
func (r *Repository) UpdateStorageBucket(ctx context.Context, sb *StorageBucket, version uint32, fieldMask []string, plugins map[string]plgpb.StoragePluginServiceClient) (*StorageBucket, error) {
	const op = "plugin.(Repository).UpdateStorageBucket"
	switch {
	case sb == nil || sb.StorageBucket == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "nil storage bucket")
	case sb.PublicId == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing public id")
	case version == 0:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing version")
	case len(fieldMask) == 0:
		return nil, errors.New(ctx, errors.EmptyFieldMask, op, "empty field mask")
	}
	for _, f := range fieldMask {
		switch f {
		case nameField, descriptionField, workerFilterField, attributesField, secretsField:
		default:
			return nil, errors.New(ctx, errors.InvalidFieldMask, op, "field can not be updated")
		}
	}
	if slices.Contains(fieldMask, workerFilterField) {
		if _, err := bexpr.CreateEvaluator(sb.WorkerFilter); strings.TrimSpace(sb.WorkerFilter) == "" || err != nil {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "invalid worker filter")
		}
	}
	newSecrets := slices.Contains(fieldMask, secretsField)
	if newSecrets && len(sb.Secrets.GetFields()) == 0 {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing secrets: only static secrets are supported")
	}

	current, err := r.LookupStorageBucket(ctx, sb.PublicId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	// Checked again by the write. Refusing here keeps a stale request away from
	// the plugin.
	if current.Version != version {
		return nil, errors.New(ctx, errors.VersionMismatch, op, "the storage bucket is at another version")
	}

	updated := current.clone()
	updated.Name, updated.Description = sb.Name, sb.Description
	if slices.Contains(fieldMask, workerFilterField) {
		updated.WorkerFilter = sb.WorkerFilter
	}
	currentAttrs := &structpb.Struct{}
	if err := proto.Unmarshal(current.Attributes, currentAttrs); err != nil {
		return nil, errors.New(ctx, errors.Decode, op, "stored attributes are invalid")
	}
	newAttrs, attributesChanged := currentAttrs, false
	if slices.Contains(fieldMask, attributesField) && len(sb.Attributes) > 0 {
		b, err := patchstruct.PatchBytes(current.Attributes, sb.Attributes)
		if err != nil {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "invalid attributes")
		}
		newAttrs = &structpb.Struct{}
		if err := proto.Unmarshal(b, newAttrs); err != nil {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "invalid attributes")
		}
		if attributesChanged = !proto.Equal(currentAttrs, newAttrs); attributesChanged {
			updated.Attributes = b
		}
	}

	dbMask, nullFields := dbw.BuildUpdatePaths(
		map[string]any{
			nameField:         updated.Name,
			descriptionField:  updated.Description,
			workerFilterField: updated.WorkerFilter,
			attributesField:   updated.Attributes,
		},
		slices.DeleteFunc(slices.Clone(fieldMask), func(f string) bool {
			return f == secretsField || (f == attributesField && !attributesChanged)
		}),
		nil,
	)

	databaseWrapper, err := r.kms.GetWrapper(ctx, current.ScopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op, errors.WithMsg("unable to get database wrapper"))
	}
	oplogWrapper, err := r.kms.GetWrapper(ctx, current.ScopeId, kms.KeyPurposeOplog)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op, errors.WithMsg("unable to get oplog wrapper"))
	}

	var secret *managedsecret.StorageBucketCredential
	if newSecrets || attributesChanged {
		plg := plugins[current.PluginId]
		if util.IsNil(plg) {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "the controller can not call this storage plugin")
		}
		stored, err := r.storedSecret(ctx, current.PublicId)
		if err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		newBucket := pluginBucket(current, newAttrs)
		if newSecrets {
			newBucket.Secrets = sb.Secrets
		}
		resp, err := plg.OnUpdateStorageBucket(ctx, &plgpb.OnUpdateStorageBucketRequest{
			CurrentBucket: pluginBucket(current, currentAttrs),
			NewBucket:     newBucket,
			Persisted:     &storagebuckets.StorageBucketPersisted{Data: stored},
		})
		if err != nil {
			return nil, errors.New(ctx, errors.Unknown, op, "the storage plugin refused the change")
		}
		persisted := resp.GetPersisted().GetData()
		switch {
		case resp.GetPersisted() == nil && !newSecrets:
			// The plugin keeps what is stored.
		case len(persisted.GetFields()) == 0:
			return nil, errors.New(ctx, errors.InvalidParameter, op, "the storage plugin returned no secret to store: only static secrets are supported")
		case !proto.Equal(persisted, stored):
			var hmac []byte
			if secret, hmac, err = newSecret(ctx, current.PublicId, persisted, databaseWrapper); err != nil {
				return nil, errors.Wrap(ctx, err, op)
			}
			updated.SecretsHmac, updated.StorageBucketCredentialId = hmac, secret.PrivateId
			dbMask = append(dbMask, "SecretsHmac", "StorageBucketCredentialId")
		}
	}
	if len(dbMask) == 0 && len(nullFields) == 0 {
		return current, nil
	}

	var result *StorageBucket
	_, err = r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(read db.Reader, w db.Writer) error {
		ticket, err := w.GetTicket(ctx, current)
		if err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("unable to get ticket"))
		}
		result = updated.clone()
		result.Secrets = nil
		var bucketMsg oplog.Message
		n, err := w.Update(ctx, result, dbMask, nullFields, db.NewOplogMsg(&bucketMsg), db.WithVersion(&version))
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		if n != 1 {
			return errors.New(ctx, errors.VersionMismatch, op, "the storage bucket was changed meanwhile")
		}
		msgs := []*oplog.Message{&bucketMsg}
		if secret != nil {
			// A bucket has one credential: the old one goes first. The bucket's
			// reference is checked at commit.
			if _, err := w.Exec(ctx, "delete from storage_bucket_credential_managed_secret where private_id = ?",
				[]any{current.StorageBucketCredentialId}); err != nil {
				return errors.Wrap(ctx, err, op)
			}
			var secretMsg oplog.Message
			if err := w.Create(ctx, secret.Clone(), db.NewOplogMsg(&secretMsg)); err != nil {
				return errors.Wrap(ctx, err, op)
			}
			msgs = append(msgs, &secretMsg)
		}
		if err := w.WriteOplogEntryWith(ctx, oplogWrapper, ticket, result.oplog(oplog.OpType_OP_TYPE_UPDATE), msgs); err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("unable to write oplog"))
		}
		// Read back the version and update time the database set.
		if err := read.LookupById(ctx, result); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		return nil
	})
	if err != nil {
		if errors.IsUniqueError(err) {
			return nil, errors.New(ctx, errors.NotUnique, op, "a storage bucket with this name exists in the scope")
		}
		return nil, errors.Wrap(ctx, err, op)
	}
	return result, nil
}

// DeleteStorageBucket deletes the bucket and its secret. A bucket that a target
// or a session recording uses is refused. The plugin is told before the delete
// is committed, so a plugin that can not be called or that fails keeps the
// bucket.
//
// Nothing calls this yet: the storage bucket API is not implemented.
func (r *Repository) DeleteStorageBucket(ctx context.Context, id string, plugins map[string]plgpb.StoragePluginServiceClient) error {
	const op = "plugin.(Repository).DeleteStorageBucket"
	current, err := r.LookupStorageBucket(ctx, id)
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	plg := plugins[current.PluginId]
	if util.IsNil(plg) {
		return errors.New(ctx, errors.InvalidParameter, op, "the controller can not call this storage plugin")
	}
	stored, err := r.storedSecret(ctx, id)
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	attrs := &structpb.Struct{}
	if err := proto.Unmarshal(current.Attributes, attrs); err != nil {
		return errors.New(ctx, errors.Decode, op, "stored attributes are invalid")
	}
	oplogWrapper, err := r.kms.GetWrapper(ctx, current.ScopeId, kms.KeyPurposeOplog)
	if err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("unable to get oplog wrapper"))
	}

	// The plugin is not called again if the transaction is retried.
	pluginCalled := false
	_, err = r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(read db.Reader, w db.Writer) error {
		// The row lock keeps a target from taking the bucket until the delete
		// is committed: the database would otherwise clear the target's field.
		if _, err := w.Exec(ctx, "select 1 from storage_plugin_storage_bucket where public_id = ? for update", []any{id}); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		used, err := inUse(ctx, read, id)
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		if used {
			return errors.New(ctx, errors.InvalidParameter, op, "the storage bucket is used by a target or a session recording")
		}
		ticket, err := w.GetTicket(ctx, current)
		if err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("unable to get ticket"))
		}
		deleted := current.clone()
		var msg oplog.Message
		n, err := w.Delete(ctx, deleted, db.NewOplogMsg(&msg))
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		if n != 1 {
			return errors.New(ctx, errors.MultipleRecords, op, "expected to delete one storage bucket")
		}
		if err := w.WriteOplogEntryWith(ctx, oplogWrapper, ticket, deleted.oplog(oplog.OpType_OP_TYPE_DELETE), []*oplog.Message{&msg}); err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("unable to write oplog"))
		}
		if !pluginCalled {
			if _, err := plg.OnDeleteStorageBucket(ctx, &plgpb.OnDeleteStorageBucketRequest{
				Bucket:    pluginBucket(current, attrs),
				Persisted: &storagebuckets.StorageBucketPersisted{Data: stored},
			}); err != nil {
				return errors.New(ctx, errors.Unknown, op, "the storage plugin refused the delete")
			}
			pluginCalled = true
		}
		return nil
	})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}

// inUse reports whether a target or a session recording refers to the bucket.
func inUse(ctx context.Context, read db.Reader, id string) (bool, error) {
	rows, err := read.Query(ctx, `
		select 1 from target_ssh where storage_bucket_id = @id
		union all select 1 from target_rdp where storage_bucket_id = @id
		union all select 1 from recording_session where storage_bucket_id = @id
		limit 1`, []any{sql.Named("id", id)})
	if err != nil {
		return false, err
	}
	defer rows.Close()
	used := rows.Next()
	return used, rows.Err()
}

// storedSecret returns the secret of the bucket as the plugin persisted it.
func (r *Repository) storedSecret(ctx context.Context, id string) (*structpb.Struct, error) {
	const op = "plugin.(Repository).storedSecret"
	secret, err := r.LookupStorageBucketSecret(ctx, id)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer secret.Release()
	out := &structpb.Struct{}
	if err := proto.Unmarshal(secret.Bytes(), out); err != nil {
		return nil, errors.New(ctx, errors.Decode, op, "stored secret is invalid")
	}
	return out, nil
}

// pluginBucket is the bucket as a plugin sees it, without a secret.
func pluginBucket(sb *StorageBucket, attrs *structpb.Struct) *storagebuckets.StorageBucket {
	return &storagebuckets.StorageBucket{
		Id:           sb.PublicId,
		ScopeId:      sb.ScopeId,
		PluginId:     sb.PluginId,
		BucketName:   sb.BucketName,
		BucketPrefix: sb.BucketPrefix,
		Attributes:   attrs,
	}
}

// newSecret returns the encrypted managed secret of the bucket under a new id,
// and the hmac of its value. The result holds no plaintext, so it can go to
// the oplog.
func newSecret(ctx context.Context, bucketId string, persisted *structpb.Struct, databaseWrapper wrapping.Wrapper) (*managedsecret.StorageBucketCredential, []byte, error) {
	const op = "plugin.newSecret"
	id, err := db.NewPrivateId(ctx, secretIdPrefix)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	plaintext, err := proto.Marshal(persisted)
	if err != nil {
		return nil, nil, errors.New(ctx, errors.Encode, op, "unable to encode the secret")
	}
	defer clear(plaintext)
	secret := &managedsecret.StorageBucketCredential{
		StorageBucketCredentialManagedSecret: &store.StorageBucketCredentialManagedSecret{
			PrivateId:       id,
			StorageBucketId: bucketId,
			Secrets:         plaintext,
		},
	}
	hmac, err := secret.HmacSecrets(ctx, databaseWrapper)
	if err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	if err := secret.Encrypt(ctx, databaseWrapper); err != nil {
		return nil, nil, errors.Wrap(ctx, err, op)
	}
	secret.Secrets = nil
	return secret, hmac, nil
}
