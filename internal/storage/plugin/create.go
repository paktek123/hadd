// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"strings"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/hashicorp/go-bexpr"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/oplog"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/paktek123/hadd/internal/storage/storagebucketcredential/managedsecret"
	"github.com/paktek123/hadd/internal/util"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// secretIdPrefix starts the private id of a storage bucket's managed secret.
const secretIdPrefix = "sbc"

// CreateStorageBucket creates a storage bucket and its secret. plugins holds the
// storage plugins the controller can call, by plugin id. sb needs a scope,
// plugin id, bucket name, worker filter, attributes and secrets. sb is not
// changed, and the returned bucket carries no secret.
//
// It fails closed: the plugin has to accept the bucket and return a secret to
// persist, which is stored encrypted with the scope's database key. Only static
// secrets are supported. Errors from the plugin are not passed on, since they
// can repeat the request, which holds the secret.
//
// Nothing calls this yet: the storage bucket API is not implemented.
func (r *Repository) CreateStorageBucket(ctx context.Context, sb *StorageBucket, plugins map[string]plgpb.StoragePluginServiceClient) (*StorageBucket, error) {
	const op = "plugin.(Repository).CreateStorageBucket"
	switch {
	case sb == nil || sb.StorageBucket == nil:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "nil storage bucket")
	case sb.PublicId != "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "public id not empty")
	case sb.ScopeId == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing scope id")
	case sb.PluginId == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing plugin id")
	case strings.TrimSpace(sb.BucketName) == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing bucket name")
	case sb.WorkerFilter == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing worker filter")
	case len(sb.Secrets.GetFields()) == 0:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing secrets: only static secrets are supported")
	}
	if _, err := bexpr.CreateEvaluator(sb.WorkerFilter); err != nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "invalid worker filter")
	}
	plg := plugins[sb.PluginId]
	if util.IsNil(plg) {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "the controller can not call this storage plugin")
	}
	attrs := &structpb.Struct{}
	if err := proto.Unmarshal(sb.Attributes, attrs); err != nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "invalid attributes")
	}

	sb = sb.clone()
	var err error
	if sb.PublicId, err = newStorageBucketId(ctx); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if sb.StorageBucketCredentialId, err = db.NewPrivateId(ctx, secretIdPrefix); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	// Every key is fetched before the plugin is called, which may rotate the
	// secret.
	databaseWrapper, err := r.kms.GetWrapper(ctx, sb.ScopeId, kms.KeyPurposeDatabase)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op, errors.WithMsg("unable to get database wrapper"))
	}
	oplogWrapper, err := r.kms.GetWrapper(ctx, sb.ScopeId, kms.KeyPurposeOplog)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op, errors.WithMsg("unable to get oplog wrapper"))
	}

	bucket := &storagebuckets.StorageBucket{
		Id:           sb.PublicId,
		ScopeId:      sb.ScopeId,
		PluginId:     sb.PluginId,
		BucketName:   sb.BucketName,
		BucketPrefix: sb.BucketPrefix,
		Attributes:   attrs,
		Secrets:      sb.Secrets,
	}
	resp, err := plg.OnCreateStorageBucket(ctx, &plgpb.OnCreateStorageBucketRequest{Bucket: bucket})
	if err != nil {
		return nil, errors.New(ctx, errors.Unknown, op, "the storage plugin refused the bucket")
	}
	persisted := resp.GetPersisted().GetData()
	if len(persisted.GetFields()) == 0 {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "the storage plugin returned no secret to store: only static secrets are supported")
	}

	created, err := r.insertStorageBucket(ctx, sb, persisted, databaseWrapper, oplogWrapper)
	if err != nil {
		// Let the plugin undo what it did, such as a rotated credential. The
		// create has failed either way, so its answer is not used.
		_, _ = plg.OnDeleteStorageBucket(context.WithoutCancel(ctx), &plgpb.OnDeleteStorageBucketRequest{
			Bucket:    bucket,
			Persisted: resp.GetPersisted(),
		})
		if errors.IsUniqueError(err) {
			return nil, errors.New(ctx, errors.NotUnique, op, "a storage bucket with this name exists in the scope")
		}
		return nil, errors.Wrap(ctx, err, op)
	}
	return created, nil
}

// insertStorageBucket writes the bucket and its encrypted secret.
func (r *Repository) insertStorageBucket(ctx context.Context, sb *StorageBucket, persisted *structpb.Struct, databaseWrapper, oplogWrapper wrapping.Wrapper) (*StorageBucket, error) {
	const op = "plugin.(Repository).insertStorageBucket"
	plaintext, err := proto.Marshal(persisted)
	if err != nil {
		return nil, errors.New(ctx, errors.Encode, op, "unable to encode the secret")
	}
	secret := &managedsecret.StorageBucketCredential{
		StorageBucketCredentialManagedSecret: &store.StorageBucketCredentialManagedSecret{
			PrivateId:       sb.StorageBucketCredentialId,
			StorageBucketId: sb.PublicId,
			Secrets:         plaintext,
		},
	}
	if sb.SecretsHmac, err = secret.HmacSecrets(ctx, databaseWrapper); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if err := secret.Encrypt(ctx, databaseWrapper); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	// The oplog must not hold the plaintext.
	clear(plaintext)
	secret.Secrets = nil

	var created *StorageBucket
	_, err = r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		ticket, err := w.GetTicket(ctx, sb)
		if err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("unable to get ticket"))
		}
		created = sb.clone()
		created.Secrets = nil
		var bucketMsg, secretMsg oplog.Message
		if err := w.Create(ctx, created, db.NewOplogMsg(&bucketMsg)); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		if err := w.Create(ctx, secret.Clone(), db.NewOplogMsg(&secretMsg)); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		if err := w.WriteOplogEntryWith(ctx, oplogWrapper, ticket, created.oplog(oplog.OpType_OP_TYPE_CREATE),
			[]*oplog.Message{&bucketMsg, &secretMsg}); err != nil {
			return errors.Wrap(ctx, err, op, errors.WithMsg("unable to write oplog"))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}
