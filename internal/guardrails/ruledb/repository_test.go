// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ruledb

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	org, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))

	_, err := New(ctx, nil, rw)
	require.ErrorIs(t, err, ErrStore)
	repo, err := New(ctx, rw, rw)
	require.NoError(t, err)

	full := guardrails.Rule{
		ID: "grr_full00001", ScopeID: proj.PublicId, Name: "n", Description: "d",
		Match:  guardrails.Match{Kind: guardrails.MatchRegexp, Pattern: `a{1,2}"\,'`},
		Action: guardrails.ActionDeny,
		Selectors: guardrails.Selectors{
			AllTargets: true,
			// characters that are special in an array literal or in JSON
			TargetIDs:    []string{`a,b`, `{c}`, `d"e\f`, "NULL", ""},
			ScopeIDs:     []string{org.PublicId},
			RoleIDs:      []string{"r_1"},
			PrincipalIDs: []string{"u_1"},
		},
		Message: "blocked", Enabled: true,
	}
	bare := guardrails.Rule{
		ID: "grr_bare00001", ScopeID: org.PublicId,
		Match: guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "rm"}, Action: guardrails.ActionDeny,
	}

	for _, r := range []guardrails.Rule{full, bare} {
		require.NoError(t, repo.Insert(ctx, guardrails.StoredRuleRecord{Rule: r, Version: 1}))
		got, err := repo.Get(ctx, r.ID)
		require.NoError(t, err)
		assert.Equal(t, guardrails.StoredRuleRecord{Rule: r, Version: 1}, got)
	}
	require.ErrorIs(t, repo.Insert(ctx, guardrails.StoredRuleRecord{Rule: full, Version: 1}), ErrStore)

	review := bare
	review.ID, review.Action = "grr_review001", guardrails.ActionRequireReview
	require.ErrorIs(t, repo.Insert(ctx, guardrails.StoredRuleRecord{Rule: review, Version: 1}), ErrStore)
	badUTF8 := bare
	badUTF8.ID, badUTF8.Selectors.TargetIDs = "grr_utf800001", []string{"a\xff"}
	require.ErrorIs(t, repo.Insert(ctx, guardrails.StoredRuleRecord{Rule: badUTF8, Version: 1}), ErrStore)

	_, err = repo.Get(ctx, "grr_missing01")
	require.ErrorIs(t, err, guardrails.ErrNotFound)

	t.Run("list", func(t *testing.T) {
		rules, err := repo.ListForScopes(ctx, []string{org.PublicId})
		require.NoError(t, err)
		assert.Equal(t, []guardrails.Rule{bare}, rules, "a project rule must not be listed for its organization")
		rules, err = repo.ListForScopes(ctx, []string{proj.PublicId, org.PublicId, "global"})
		require.NoError(t, err)
		assert.Equal(t, []guardrails.Rule{bare, full}, rules)
		for _, scopes := range [][]string{nil, {}, {""}} {
			_, err = repo.ListForScopes(ctx, scopes)
			require.ErrorIs(t, err, ErrStore)
		}
	})

	t.Run("list for project", func(t *testing.T) {
		rules, scopes, err := repo.ListForProject(ctx, proj.PublicId)
		require.NoError(t, err)
		assert.Equal(t, []guardrails.Rule{bare, full}, rules)
		assert.Equal(t, []string{proj.PublicId, org.PublicId, "global"}, scopes)
		for _, id := range []string{"", "p_missing0001", org.PublicId} {
			_, _, err = repo.ListForProject(ctx, id)
			require.ErrorIs(t, err, ErrStore, id)
		}
	})

	t.Run("update and delete", func(t *testing.T) {
		next := bare
		next.Match.Pattern, next.Enabled = "dd", true
		moved := next
		moved.ScopeID = proj.PublicId
		require.ErrorIs(t, repo.Update(ctx, guardrails.StoredRuleRecord{Rule: moved, Version: 2}, 1), ErrVersionConflict)
		require.NoError(t, repo.Update(ctx, guardrails.StoredRuleRecord{Rule: next, Version: 2}, 1))
		got, err := repo.Get(ctx, bare.ID)
		require.NoError(t, err)
		assert.Equal(t, guardrails.StoredRuleRecord{Rule: next, Version: 2}, got)

		require.ErrorIs(t, repo.Update(ctx, guardrails.StoredRuleRecord{Rule: bare, Version: 2}, 1), ErrVersionConflict)
		require.ErrorIs(t, repo.Delete(ctx, bare.ID, 1), ErrVersionConflict)
		require.NoError(t, repo.Delete(ctx, bare.ID, 2))
		_, err = repo.Get(ctx, bare.ID)
		require.ErrorIs(t, err, guardrails.ErrNotFound)
	})
}
