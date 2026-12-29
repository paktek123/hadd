// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/types/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The worker of a connection key is remembered after the key leaves the record,
// for as long as the worker exists.
func TestPeerWorkerId(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	require.NoError(t, kmsCache.CreateKeys(ctx, scope.Global.String()))
	repo, err := server.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)

	var keyId string
	w := server.TestPkiWorker(t, conn, wrapper, server.WithTestPkiWorkerAuthorizedKeyId(&keyId))
	v := &workerCallVerifier{}
	peer := func(keyId string) string {
		id, err := v.peerWorkerId(ctx, repo, keyId)
		require.NoError(t, err)
		return id
	}
	assert.Equal(t, w.GetPublicId(), peer(keyId))

	_, err = rw.Exec(ctx, "delete from worker_auth_authorized where worker_key_identifier = ?", []any{keyId})
	require.NoError(t, err)
	assert.Equal(t, w.GetPublicId(), peer(keyId), "the key is replaced")
	assert.Empty(t, peer("never-on-record"))

	_, err = repo.DeleteWorker(ctx, w.GetPublicId())
	require.NoError(t, err)
	assert.Empty(t, peer(keyId), "the worker is deleted")
	_, ok := v.peers.Load(keyId)
	assert.False(t, ok)
}
