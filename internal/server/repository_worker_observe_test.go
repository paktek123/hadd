// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/types/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpsertWorkerStatus_ObserveWebAddress(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	kmsCache := kms.TestKms(t, conn, db.TestWrapper(t))
	require.NoError(t, kmsCache.CreateKeys(ctx, scope.Global.String(), kms.WithRandomReader(rand.Reader)))
	repo, err := server.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)

	report := func(address string) []string {
		t.Helper()
		w := server.NewWorker(scope.Global.String(), server.WithAddress("worker:9202"), server.WithName("web"),
			server.WithOperationalState("active"), server.WithLocalStorageState("unknown"))
		_, err := repo.UpsertWorkerStatus(ctx, w, server.WithObserveWebAddress(address))
		require.NoError(t, err)
		rows, err := rw.Query(ctx, "select address from server_worker_observe_address", nil)
		require.NoError(t, err)
		defer rows.Close()
		var got []string
		for rows.Next() {
			var a string
			require.NoError(t, rows.Scan(&a))
			got = append(got, a)
		}
		require.NoError(t, rows.Err())
		return got
	}

	assert.Empty(t, report(""))
	assert.Equal(t, []string{"worker.example.com:9203"}, report("worker.example.com:9203"))
	assert.Equal(t, []string{"new.example.com:9203"}, report("new.example.com:9203"))
	assert.Empty(t, report("https://new.example.com/path"), "not a host and port")
	assert.NotEmpty(t, report("new.example.com:9203"))
	assert.Empty(t, report(""), "the listener was turned off")
}
