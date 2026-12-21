// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/paktek123/hadd/internal/storage/storagebucketcredential/managedsecret"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestLookupStorageBucketFailsClosed(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	repo, err := NewRepository(ctx, rw, rw, kms.TestKms(t, conn, wrapper), scheduler.TestScheduler(t, conn, wrapper))
	require.NoError(t, err)

	_, err = repo.LookupStorageBucket(ctx, "")
	require.Error(t, err)
	assert.True(t, errors.Match(errors.T(errors.InvalidParameter), err))

	_, err = repo.LookupStorageBucket(ctx, "sb_unknown123")
	require.Error(t, err)
	assert.True(t, errors.Match(errors.T(errors.RecordNotFound), err))

	s, err := repo.LookupStorageBucketSecret(ctx, "sb_unknown123")
	require.Error(t, err)
	assert.True(t, s.IsEmpty())
	assert.Contains(t, err.Error(), "sb_unknown123")
}

func TestLookupStorageBucketSecretRoundTrip(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	repo, err := NewRepository(ctx, rw, rw, kmsCache, scheduler.TestScheduler(t, conn, wrapper))
	require.NoError(t, err)

	iamRepo := iam.TestRepo(t, conn, wrapper)
	org, _ := iam.TestScopes(t, iamRepo)
	plg := hostplugin.TestPlugin(t, conn, "lookup-test", hostplugin.WithStorageFlag(true))

	const canary = "canary-secret-value"
	// The bucket and its credential reference each other through deferred
	// foreign keys, so both rows are written in one transaction.
	insert := func(id, name string, withSecret bool) {
		w, err := kmsCache.GetWrapper(ctx, org.PublicId, kms.KeyPurposeDatabase)
		require.NoError(t, err)
		secrets, err := proto.Marshal(&structpb.Struct{Fields: map[string]*structpb.Value{"k": structpb.NewStringValue(canary)}})
		require.NoError(t, err)
		_, err = rw.DoTx(ctx, 1, db.ExpBackoff{}, func(_ db.Reader, wr db.Writer) error {
			if _, err := wr.Exec(ctx, `insert into storage_plugin_storage_bucket
				(public_id, scope_id, plugin_id, bucket_name, worker_filter, secrets_hmac, storage_bucket_credential_id)
				values (?, ?, ?, ?, '"x" in "/tags/x"', 'hmac', ?)`,
				[]any{id, org.PublicId, plg.GetPublicId(), name, "sbc_" + id}); err != nil {
				return err
			}
			if !withSecret {
				_, err := wr.Exec(ctx, `insert into storage_bucket_credential (private_id, storage_bucket_id) values (?, ?)`,
					[]any{"sbc_" + id, id})
				return err
			}
			// Creating the managed secret also writes its parent credential row.
			c := &managedsecret.StorageBucketCredential{StorageBucketCredentialManagedSecret: &store.StorageBucketCredentialManagedSecret{
				PrivateId: "sbc_" + id, StorageBucketId: id, Secrets: secrets,
			}}
			if err := c.Encrypt(ctx, w); err != nil {
				return err
			}
			return wr.Create(ctx, c)
		})
		require.NoError(t, err)
	}

	t.Run("found with secret", func(t *testing.T) {
		insert("sb_found00001", "found", true)
		sb, err := repo.LookupStorageBucket(ctx, "sb_found00001")
		require.NoError(t, err)
		assert.Equal(t, "found", sb.BucketName)
		s, err := repo.LookupStorageBucketSecret(ctx, "sb_found00001")
		require.NoError(t, err)
		assert.False(t, s.IsEmpty())
		assert.Contains(t, string(s.Bytes()), canary)
		for _, out := range []string{fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s)} {
			assert.NotContains(t, out, canary)
		}
		j, err := json.Marshal(s)
		require.NoError(t, err)
		assert.NotContains(t, string(j), canary)
	})
	t.Run("bucket without secret", func(t *testing.T) {
		insert("sb_nosecret01", "nosecret", false)
		s, err := repo.LookupStorageBucketSecret(ctx, "sb_nosecret01")
		require.Error(t, err)
		assert.True(t, s.IsEmpty())
		assert.Contains(t, err.Error(), "sb_nosecret01")
		assert.NotContains(t, err.Error(), canary)
	})
	t.Run("wrong wrapper", func(t *testing.T) {
		insert("sb_wrongwrap1", "wrongwrap", true)
		// A repository whose KMS has no keys for the bucket's scope cannot decrypt.
		otherConn, _ := db.TestSetup(t, "postgres")
		otherRw := db.New(otherConn)
		otherWrapper := db.TestWrapper(t)
		other, err := NewRepository(ctx, rw, otherRw, kms.TestKms(t, otherConn, otherWrapper), scheduler.TestScheduler(t, otherConn, otherWrapper))
		require.NoError(t, err)
		s, err := other.LookupStorageBucketSecret(ctx, "sb_wrongwrap1")
		require.Error(t, err)
		assert.True(t, s.IsEmpty())
		assert.NotContains(t, err.Error(), canary)
	})
}
