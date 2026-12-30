// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package reviewdb

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShow(t *testing.T) {
	assert.Equal(t, "rm -rf /tmp/a\n\\tb \\\\u{41}", show("rm -rf /tmp/a\n\tb \\u{41}"))
	assert.Equal(t, `r\u{43C} a\u{FE0F}\u{3164}\u{202E}\u{D}`, show("r\u043c a\ufe0f\u3164\u202e\r"))
}

func TestCommandStore(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	_, project := iam.TestScopes(t, iamRepo)
	target := tcp.TestTarget(ctx, t, conn, project.PublicId, "reviewed")
	requester := iam.TestUser(t, iamRepo, "global").PublicId
	approver := iam.TestUser(t, iamRepo, "global").PublicId

	reviews, err := New(rw, rw)
	require.NoError(t, err)
	store, err := NewCommandStore(rw, rw, kmsCache)
	require.NoError(t, err)
	_, err = NewCommandStore(rw, rw, nil)
	assert.ErrorIs(t, err, ErrStore)

	open := func(t *testing.T, id, command string) {
		t.Helper()
		b, err := Bind("rule_1", target.GetPublicId(), requester, []byte(command))
		require.NoError(t, err)
		got, _, err := reviews.Open(ctx, b, id, time.Minute)
		require.NoError(t, err)
		require.Equal(t, id, got)
	}
	count := func(t *testing.T, q string, args ...any) int {
		t.Helper()
		rows, err := rw.Query(ctx, q, args)
		require.NoError(t, err)
		defer rows.Close()
		require.True(t, rows.Next())
		var n int
		require.NoError(t, rows.Scan(&n))
		return n
	}
	stored := func(t *testing.T, id string) int {
		t.Helper()
		return count(t, `select count(*) from guardrail_review_command where review_id = ?`, id)
	}

	const secret = "AKIAIOSFODNN7EXAMPLE"
	command := "deploy --key " + secret + " r\u043c"
	open(t, "grr_1", command)

	t.Run("another command is refused", func(t *testing.T) {
		assert.ErrorIs(t, store.Keep(ctx, "grr_1", []byte(command+" ")), ErrNotFound)
		assert.ErrorIs(t, store.Keep(ctx, "grr_missing", []byte(command)), ErrNotFound)
		for _, bad := range []string{"", "\xff", strings.Repeat("a", guardrails.MaxCommandLen+1)} {
			assert.ErrorIs(t, store.Keep(ctx, "grr_1", []byte(bad)), ErrInvalid)
		}
		assert.Zero(t, stored(t, "grr_1"))
		_, err := store.Get(ctx, "grr_1")
		assert.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("masked, escaped and encrypted", func(t *testing.T) {
		require.NoError(t, store.Keep(ctx, "grr_1", []byte(command)))
		require.NoError(t, store.Keep(ctx, "grr_1", []byte(command)))
		view, err := store.Get(ctx, "grr_1")
		require.NoError(t, err)
		assert.True(t, view.Masked)
		assert.NotContains(t, view.Text, secret)
		assert.Contains(t, view.Text, `r\u{43C}`)
		assert.Zero(t, count(t, `select position(convert_to('deploy', 'UTF8') in ct_command) from guardrail_review_command where review_id = 'grr_1'`))
	})

	t.Run("a command of one row is refused in another", func(t *testing.T) {
		open(t, "grr_swap", "swap")
		_, err := rw.Exec(ctx, `insert into guardrail_review_command (review_id, project_id, ct_command, key_id)
			select 'grr_swap', project_id, ct_command, key_id from guardrail_review_command where review_id = 'grr_1'`, nil)
		require.NoError(t, err)
		_, err = store.Get(ctx, "grr_swap")
		assert.ErrorIs(t, err, ErrStore)
	})

	t.Run("a decided review", func(t *testing.T) {
		open(t, "grr_2", "approved later")
		require.NoError(t, store.Keep(ctx, "grr_2", []byte("approved later")))
		require.NoError(t, reviews.Decide(ctx, "grr_2", approver, true))
		view, err := store.Get(ctx, "grr_2")
		require.NoError(t, err)
		assert.Equal(t, CommandView{Text: "approved later"}, view)
		assert.ErrorIs(t, store.Keep(ctx, "grr_2", []byte("approved later")), ErrNotFound)

		require.NoError(t, reviews.Decide(ctx, "grr_1", approver, false))
		assert.Zero(t, stored(t, "grr_1"))
	})

	t.Run("rewrap", func(t *testing.T) {
		before := count(t, `select count(*) from guardrail_review_command c join kms_data_key_version v on v.private_id = c.key_id where c.review_id = 'grr_2'`)
		require.Equal(t, 1, before)
		rows, err := rw.Query(ctx, `select key_id from guardrail_review_command where review_id = 'grr_2'`, nil)
		require.NoError(t, err)
		require.True(t, rows.Next())
		var old string
		require.NoError(t, rows.Scan(&old))
		require.NoError(t, rows.Close())
		require.NoError(t, kmsCache.RotateKeys(ctx, project.PublicId))
		require.NoError(t, rewrapCommandFn(ctx, old, project.PublicId, rw, rw, kmsCache))
		assert.Zero(t, count(t, `select count(*) from guardrail_review_command where review_id = 'grr_2' and key_id = ?`, old))
		view, err := store.Get(ctx, "grr_2")
		require.NoError(t, err)
		assert.Equal(t, "approved later", view.Text)
	})

	t.Run("lapsed", func(t *testing.T) {
		b, err := Bind("rule_1", target.GetPublicId(), requester, []byte("short lived"))
		require.NoError(t, err)
		_, _, err = reviews.Open(ctx, b, "grr_3", 2*time.Second)
		require.NoError(t, err)
		require.NoError(t, store.Keep(ctx, "grr_3", []byte("short lived")))
		time.Sleep(3 * time.Second)
		_, err = store.Get(ctx, "grr_3")
		assert.ErrorIs(t, err, ErrNotFound)
		s := scheduler.TestScheduler(t, conn, wrapper)
		assert.Error(t, RegisterJob(ctx, nil, store))
		assert.Error(t, RegisterJob(ctx, s, nil))
		require.NoError(t, RegisterJob(ctx, s, store))
		require.NoError(t, deleteExpiredJob{store: store}.Run(ctx, 0))
		assert.Zero(t, stored(t, "grr_3"))
	})
}
