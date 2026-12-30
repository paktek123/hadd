// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package paramstore

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const canary = "CANARY-param-value-3b9e"

func TestRepository(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	_, project := iam.TestScopes(t, iamRepo)
	projectId := project.PublicId
	requester := iam.TestUser(t, iamRepo, "global").PublicId
	approver := iam.TestUser(t, iamRepo, "global").PublicId
	exec := func(t *testing.T, q string, args ...any) error {
		t.Helper()
		_, err := rw.Exec(ctx, q, args)
		return err
	}
	approval := func(t *testing.T, id string) {
		t.Helper()
		require.NoError(t, exec(t, `insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
			values (?, ?, 'f', now() + interval '1 hour')`, id, requester))
	}
	stored := func(t *testing.T, id string) int {
		t.Helper()
		rows, err := rw.Query(ctx, `select count(*) from runbook_run_parameter where approval_id = ?`, []any{id})
		require.NoError(t, err)
		defer rows.Close()
		require.True(t, rows.Next())
		var n int
		require.NoError(t, rows.Scan(&n))
		return n
	}
	repo, err := New(rw, rw, kmsCache)
	require.NoError(t, err)
	params := map[string]string{"SVC": canary, "NOTE": "two\n\tlines"}

	t.Run("round trip, encrypted at rest", func(t *testing.T) {
		approval(t, "rbap_1")
		require.NoError(t, repo.Put(ctx, "rbap_1", projectId, params))
		got, gotProject, err := repo.Get(ctx, "rbap_1")
		require.NoError(t, err)
		assert.Equal(t, params, got)
		assert.Equal(t, projectId, gotProject)
		rows, err := rw.Query(ctx, `select position(convert_to(?, 'UTF8') in ct_parameters) from runbook_run_parameter`, []any{canary})
		require.NoError(t, err)
		defer rows.Close()
		require.True(t, rows.Next())
		var at int
		require.NoError(t, rows.Scan(&at))
		assert.Zero(t, at)
		assert.ErrorIs(t, repo.Put(ctx, "rbap_1", projectId, params), ErrStore, "stored once")
	})

	t.Run("values of one row are refused in another", func(t *testing.T) {
		approval(t, "rbap_swap")
		require.NoError(t, exec(t, `insert into runbook_run_parameter (approval_id, project_id, ct_parameters, key_id)
			select 'rbap_swap', project_id, ct_parameters, key_id from runbook_run_parameter where approval_id = 'rbap_1'`))
		got, _, err := repo.Get(ctx, "rbap_swap")
		assert.ErrorIs(t, err, ErrStore)
		assert.Nil(t, got)
		require.NoError(t, exec(t, `delete from runbook_run_parameter where approval_id = 'rbap_swap'`))
	})

	t.Run("refused input", func(t *testing.T) {
		approval(t, "rbap_bad")
		many := map[string]string{}
		for i := range runbook.MaxParameters + 1 {
			many[fmt.Sprintf("P%d", i)] = "v"
		}
		assert.ErrorIs(t, repo.Put(ctx, "rbap_bad", projectId, many), ErrInvalid)
		for name, p := range map[string]map[string]string{
			"bidi override": {"A": "a\u202eb"},
			"zero width":    {"A": "a\u200bb"},
			"isolate":       {"A": "\u2066a"},
			"hangul filler": {"A": "a\u3164"},
			"line sep":      {"A": "a\u2028b"},
			"variation":     {"A": "a\ufe0f"},
			"supplement":    {"A": "a\U000e0101"},
			"escape":        {"A": "a\x1b[2Jb"},
			"return":        {"A": "a\rb"},
			"not utf8":      {"A": "a\xffb"},
			"name":          {"A\u200e": "v"},
			"empty name":    {"": "v"},
			"too large":     {"A": strings.Repeat("a", MaxBytes)},
		} {
			assert.ErrorIs(t, repo.Put(ctx, "rbap_bad", projectId, p), ErrInvalid, name)
		}
		assert.Zero(t, stored(t, "rbap_bad"))
		assert.ErrorIs(t, repo.Put(ctx, "rbap_none", projectId, params), ErrStore, "no such approval")
	})

	t.Run("deny and consume delete the values", func(t *testing.T) {
		approval(t, "rbap_denied")
		approval(t, "rbap_used")
		require.NoError(t, repo.Put(ctx, "rbap_denied", projectId, params))
		require.NoError(t, repo.Put(ctx, "rbap_used", projectId, params))
		require.NoError(t, exec(t, `update runbook_approval set state = 'denied', approver_id = ? where public_id = 'rbap_denied'`, approver))
		assert.Zero(t, stored(t, "rbap_denied"))
		require.NoError(t, exec(t, `update runbook_approval set state = 'approved', approver_id = ? where public_id = 'rbap_used'`, approver))
		assert.Equal(t, 1, stored(t, "rbap_used"), "an approved run still needs them")
		require.NoError(t, exec(t, `update runbook_approval set state = 'consumed' where public_id = 'rbap_used'`))
		assert.Zero(t, stored(t, "rbap_used"))
		assert.ErrorIs(t, repo.Put(ctx, "rbap_used", projectId, params), ErrStore, "not pending")
		_, _, err := repo.Get(ctx, "rbap_used")
		assert.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("expiry", func(t *testing.T) {
		require.NoError(t, exec(t, `insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
			values ('rbap_short', ?, 'f', now() + interval '2 seconds')`, requester))
		require.NoError(t, repo.Put(ctx, "rbap_short", projectId, params))
		require.NoError(t, exec(t, `select pg_sleep(2.1)`))
		_, _, err := repo.Get(ctx, "rbap_short")
		assert.ErrorIs(t, err, ErrNotFound)
		n, err := repo.DeleteExpired(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Zero(t, stored(t, "rbap_short"))
		assert.Equal(t, 1, stored(t, "rbap_1"), "live values stay")
	})

	t.Run("rewrap, then destroy the old key version", func(t *testing.T) {
		keyOf := func() string {
			rows, err := rw.Query(ctx, `select key_id from runbook_run_parameter where approval_id = 'rbap_1'`, nil)
			require.NoError(t, err)
			defer rows.Close()
			require.True(t, rows.Next())
			var id string
			require.NoError(t, rows.Scan(&id))
			return id
		}
		old := keyOf()
		require.NoError(t, kmsCache.RotateKeys(ctx, projectId))
		require.NoError(t, rewrapFn(ctx, old, projectId, rw, rw, kmsCache))
		assert.NotEqual(t, old, keyOf())
		got, _, err := repo.Get(ctx, "rbap_1")
		require.NoError(t, err)
		assert.Equal(t, params, got)
		// The old version is no longer referenced by this table.
		require.NoError(t, exec(t, `delete from kms_data_key_version where private_id = ?`, old))
		got, _, err = repo.Get(ctx, "rbap_1")
		require.NoError(t, err)
		assert.Equal(t, params, got)
	})

	t.Run("deleting the project removes the values", func(t *testing.T) {
		_, err := iamRepo.DeleteScope(ctx, projectId)
		require.NoError(t, err)
		assert.Zero(t, stored(t, "rbap_1"))
	})
}
