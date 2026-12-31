// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ruledb

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListForTarget(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, db.TestWrapper(t))
	org, proj := iam.TestScopes(t, iamRepo)
	otherOrg, otherProj := iam.TestScopes(t, iamRepo)
	const target = "tssh_1234567890"

	_, err := New(ctx, nil)
	require.ErrorIs(t, err, ErrStore)
	repo, err := New(ctx, rw)
	require.NoError(t, err)

	insert := func(id, scope, targetId string, enabled bool) {
		t.Helper()
		_, err := rw.Exec(ctx, `insert into analyzer_rule
  (public_id, scope_id, target_ids, triggers, low_action, medium_action, high_action, enabled)
values (?, ?, array['tssh_0000000000', ?], array['rm -rf', 'a,b{"c'], 'allow', 'warn', 'require_approval', ?)`,
			[]any{id, scope, targetId, enabled})
		require.NoError(t, err)
	}
	insert("alr_project001", proj.PublicId, target, true)
	insert("alr_org0000001", org.PublicId, target, true)
	insert("alr_global0001", "global", target, true)
	insert("alr_disabled01", proj.PublicId, target, false)
	insert("alr_othertgt01", proj.PublicId, "tssh_9999999999", true)
	// Rules of scopes that do not hold the target.
	insert("alr_otherprj01", otherProj.PublicId, target, true)
	insert("alr_otherorg01", otherOrg.PublicId, target, true)

	got, err := repo.ListForTarget(ctx, proj.PublicId, target)
	require.NoError(t, err)
	var ids []string
	for _, r := range got {
		ids = append(ids, r.Id)
		assert.Equal(t, []string{target}, r.TargetIds)
		assert.False(t, r.AllStatements)
		assert.Equal(t, []string{"rm -rf", `a,b{"c`}, r.Triggers)
		assert.Equal(t, map[aianalyzer.Level]aianalyzer.Action{
			aianalyzer.LevelLow:    aianalyzer.ActionAllow,
			aianalyzer.LevelMedium: aianalyzer.ActionWarn,
			aianalyzer.LevelHigh:   aianalyzer.ActionRequireApproval,
		}, r.Actions)
	}
	assert.Equal(t, []string{"alr_global0001", "alr_org0000001", "alr_project001"}, ids)

	for _, id := range []string{"", "p_missing0001", org.PublicId} {
		_, err = repo.ListForTarget(ctx, id, target)
		require.ErrorIs(t, err, ErrStore, id)
	}
	_, err = repo.ListForTarget(ctx, proj.PublicId, "")
	require.ErrorIs(t, err, ErrStore)
}
