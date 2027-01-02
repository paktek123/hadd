// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package oss_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/password"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/db/common"
	"github.com/paktek123/hadd/internal/db/schema"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/testing/dbtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An account that is locked before the counters move to their own table stays
// locked, with its recovery codes.
func TestMfaAccountStateMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const prior, migration = 176001, 177001
	dialect := dbtest.Postgres

	c, u, _, err := dbtest.StartUsingTemplate(dialect, dbtest.WithTemplate(dbtest.Template1))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c()) })
	sqlDB, err := common.SqlOpen(dialect, u)
	require.NoError(t, err)

	migrate := func(version int) {
		m, err := schema.NewManager(ctx, schema.Dialect(dialect), sqlDB, schema.WithEditions(
			schema.TestCreatePartialEditions(schema.Dialect(dialect), schema.PartialEditions{"oss": version}),
		))
		require.NoError(t, err)
		_, err = m.ApplyMigrations(ctx)
		require.NoError(t, err)
	}
	migrate(prior)

	conn, err := db.Open(ctx, db.Postgres, u)
	require.NoError(t, err)
	wrapper := db.TestWrapper(t)
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	method := password.TestAuthMethod(t, conn, org.PublicId)
	account := password.TestAccount(t, conn, method.PublicId, "locked").PublicId

	rw := db.New(conn)
	locked := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	_, err = rw.Exec(ctx, `
insert into auth_password_mfa_totp (account_id, ct_secret, key_id, confirmed_time, failures, window_start, locked_until)
select ?, '\x01'::bytea, private_id, now(), 5, now(), ? from kms_data_key_version limit 1`, []any{account, locked})
	require.NoError(t, err)
	_, err = rw.Exec(ctx, `insert into auth_password_mfa_recovery_code (account_id, code_hash) values (?, sha256('a'))`, []any{account})
	require.NoError(t, err)

	migrate(migration)

	var failures int
	var until sql.NullTime
	require.NoError(t, sqlDB.QueryRowContext(ctx,
		`select failures, locked_until from auth_password_mfa_account where account_id = $1`, account).Scan(&failures, &until))
	assert.Equal(t, 5, failures)
	assert.True(t, until.Valid && until.Time.Equal(locked))
	var codes int
	require.NoError(t, sqlDB.QueryRowContext(ctx,
		`select count(*) from auth_password_mfa_recovery_code where account_id = $1`, account).Scan(&codes))
	assert.Equal(t, 1, codes)

	var windowSet bool
	require.NoError(t, sqlDB.QueryRowContext(ctx,
		`select window_start is not null from auth_password_mfa_account where account_id = $1`, account).Scan(&windowSet))
	assert.True(t, windowSet)

	var oldColumns int
	require.NoError(t, sqlDB.QueryRowContext(ctx, `
select count(*) from information_schema.columns
 where table_name = 'auth_password_mfa_totp'
   and column_name in ('failures', 'window_start', 'locked_until')`).Scan(&oldColumns))
	assert.Zero(t, oldColumns)

	// Removing the migrated factor removes the account state and its codes.
	_, err = sqlDB.ExecContext(ctx, `delete from auth_password_mfa_totp where account_id = $1`, account)
	require.NoError(t, err)
	var left int
	require.NoError(t, sqlDB.QueryRowContext(ctx, `
select (select count(*) from auth_password_mfa_account where account_id = $1)
     + (select count(*) from auth_password_mfa_recovery_code where account_id = $1)`, account).Scan(&left))
	assert.Zero(t, left)
}
