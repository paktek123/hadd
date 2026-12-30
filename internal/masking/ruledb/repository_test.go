// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ruledb

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListForProject(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	org, proj := iam.TestScopes(t, iamRepo)
	_, otherProj := iam.TestScopes(t, iamRepo)

	_, err := New(ctx, nil)
	require.ErrorIs(t, err, ErrStore)
	repo, err := New(ctx, rw)
	require.NoError(t, err)

	insert := func(id, scope, detector, regex string) {
		t.Helper()
		_, err := rw.Exec(ctx, `insert into masking_rule
  (public_id, scope_id, detector, regex, replacement, target_ids, principal_ids, enabled)
values (?, ?, ?, ?, 'x', array['a,b', '{c}', 'd"e'], array['u_1'], false)`,
			[]any{id, scope, detector, regex})
		require.NoError(t, err)
	}
	insert("mr_project001", proj.PublicId, "regex", `a{1,2}"\,'`)
	insert("mr_org0000001", org.PublicId, "email", "")
	insert("mr_global0001", "global", "jwt", "")
	insert("mr_other00001", otherProj.PublicId, "iban", "")

	rules, scopes, err := repo.ListForProject(ctx, proj.PublicId)
	require.NoError(t, err)
	assert.Equal(t, []string{proj.PublicId, org.PublicId, "global"}, scopes)
	sel := masking.Selectors{TargetIDs: []string{"a,b", "{c}", `d"e`}, PrincipalIDs: []string{"u_1"}}
	assert.Equal(t, []masking.Rule{
		{ID: "mr_global0001", ScopeID: "global", Detector: masking.KindJWT, Replacement: "x", AppliesTo: sel},
		{ID: "mr_org0000001", ScopeID: org.PublicId, Detector: masking.KindEmail, Replacement: "x", AppliesTo: sel},
		{ID: "mr_project001", ScopeID: proj.PublicId, Detector: masking.KindRegex, Regex: `a{1,2}"\,'`, Replacement: "x", AppliesTo: sel},
	}, rules)

	for _, id := range []string{"", "p_missing0001", org.PublicId} {
		_, _, err = repo.ListForProject(ctx, id)
		require.ErrorIs(t, err, ErrStore, id)
	}
}
