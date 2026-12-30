// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

type memRules map[string]StoredRuleRecord

func (m memRules) Get(_ context.Context, id string) (StoredRuleRecord, error) {
	r, ok := m[id]
	if !ok {
		return StoredRuleRecord{}, ErrNotFound
	}
	return r, nil
}

func (m memRules) Insert(_ context.Context, r StoredRuleRecord) error {
	m[r.Rule.ID] = r
	return nil
}

func (m memRules) Update(ctx context.Context, r StoredRuleRecord, _ uint32) error {
	return m.Insert(ctx, r)
}

func (m memRules) Delete(_ context.Context, id string, _ uint32) error {
	delete(m, id)
	return nil
}

type adminFixture struct {
	admin    *Admin
	repo     memRules
	changes  []RuleChange
	covered  bool
	covErr   error
	auditErr error
}

func newAdmin() *adminFixture {
	f := &adminFixture{repo: memRules{}}
	n := 0
	f.admin = &Admin{
		Repo: f.repo,
		Allowed: func(_ context.Context, actor, scope string, _ Verb) (bool, error) {
			return actor == "u_admin" && scope == "p_1", nil
		},
		Covered: func(context.Context, string, Rule) (bool, error) { return f.covered, f.covErr },
		Audit: func(_ context.Context, c RuleChange) error {
			if f.auditErr != nil {
				return f.auditErr
			}
			f.changes = append(f.changes, c)
			return nil
		},
		NewID: func() (string, error) { n++; return fmt.Sprintf("gr_%d", n), nil },
	}
	return f
}

func adminRule() Rule {
	return Rule{
		ScopeID: "p_1", Enabled: true, Action: ActionDeny,
		Match: Match{Kind: MatchPrefix, Pattern: "shutdown"}, Selectors: Selectors{AllTargets: true},
	}
}

func TestAdminLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newAdmin()
	rec, err := f.admin.Create(ctx, "u_admin", adminRule())
	require.NoError(t, err)
	next := rec.Rule
	next.Match.Pattern = "reboot"
	rec, err = f.admin.Update(ctx, "u_admin", next, rec.Version)
	require.NoError(t, err)
	require.EqualValues(t, 2, rec.Version)
	require.NoError(t, f.admin.Delete(ctx, "u_admin", rec.Rule.ID, rec.Version))
	require.Empty(t, f.repo)
	require.Equal(t, []RuleChange{
		{"u_admin", "gr_1", "p_1", VerbCreate, 0, 1},
		{"u_admin", "gr_1", "p_1", VerbUpdate, 1, 2},
		{"u_admin", "gr_1", "p_1", VerbDelete, 2, 0},
	}, f.changes)
}

func TestAdminRefusals(t *testing.T) {
	ctx := context.Background()
	f := newAdmin()
	rec, err := f.admin.Create(ctx, "u_admin", adminRule())
	require.NoError(t, err)
	before := f.repo[rec.Rule.ID]

	weaker := rec.Rule
	weaker.Enabled = false
	renamed := rec.Rule
	renamed.Name = "new name"
	moved := rec.Rule
	moved.ScopeID = "p_2"

	_, err = f.admin.Create(ctx, "u_other", adminRule())
	require.ErrorIs(t, err, ErrForbidden)
	_, err = f.admin.Update(ctx, "u_other", weaker, 1)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, f.admin.Delete(ctx, "u_other", rec.Rule.ID, 1), ErrNotFound)
	_, err = f.admin.Update(ctx, "u_admin", moved, 1)
	require.ErrorIs(t, err, ErrInvalidRule)
	require.ErrorIs(t, f.admin.Delete(ctx, "u_admin", rec.Rule.ID, 9), ErrInvalidRule)

	review := adminRule()
	review.Action = ActionRequireReview
	_, err = f.admin.Create(ctx, "u_admin", review)
	require.NoError(t, err)
	invalidOff := adminRule()
	invalidOff.Enabled, invalidOff.Match.Pattern = false, ""
	_, err = f.admin.Create(ctx, "u_admin", invalidOff)
	require.ErrorIs(t, err, ErrInvalidRule)

	f.covered = true
	_, err = f.admin.Update(ctx, "u_admin", weaker, 1)
	require.ErrorIs(t, err, ErrSeparation)
	require.ErrorIs(t, f.admin.Delete(ctx, "u_admin", rec.Rule.ID, 1), ErrSeparation)
	f.covered, f.covErr = false, errors.New("unknown")
	_, err = f.admin.Update(ctx, "u_admin", weaker, 1)
	require.ErrorIs(t, err, ErrSeparation)

	f.covErr, f.auditErr = nil, errors.New("canary")
	_, err = f.admin.Create(ctx, "u_admin", adminRule())
	require.ErrorIs(t, err, ErrAuditRefused)
	_, err = f.admin.Update(ctx, "u_admin", renamed, 1)
	require.ErrorIs(t, err, ErrAuditRefused)
	require.NotContains(t, err.Error(), "canary")
	require.ErrorIs(t, f.admin.Delete(ctx, "u_admin", rec.Rule.ID, 1), ErrAuditRefused)

	// The first rule and the require_review one.
	require.Len(t, f.repo, 2)
	require.Equal(t, before, f.repo[rec.Rule.ID])
	require.Len(t, f.changes, 2)

	// A change that weakens nothing needs no second administrator.
	f.auditErr, f.covered = nil, true
	_, err = f.admin.Update(ctx, "u_admin", renamed, 1)
	require.NoError(t, err)

	_, err = (&Admin{}).Create(ctx, "u_admin", adminRule())
	require.ErrorIs(t, err, ErrAdminConfig)
}

func TestAdminUpdateThatChangesNothing(t *testing.T) {
	ctx := context.Background()
	f := newAdmin()
	rec, err := f.admin.Create(ctx, "u_admin", adminRule())
	require.NoError(t, err)

	// An empty list is stored like a missing one. With a session the rule
	// covers, this still needs no second administrator: nothing weakens.
	same := rec.Rule
	same.Selectors.TargetIDs = []string{}
	f.covered = true
	got, err := f.admin.Update(ctx, "u_admin", same, rec.Version)
	require.NoError(t, err)
	require.Equal(t, rec, got)
	require.Len(t, f.changes, 1, "nothing changed, so nothing is audited")
	require.Equal(t, rec, f.repo[rec.Rule.ID])

	// The caller must still be permitted and current.
	_, err = f.admin.Update(ctx, "u_other", same, rec.Version)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = f.admin.Update(ctx, "u_admin", same, rec.Version+1)
	require.ErrorIs(t, err, ErrInvalidRule)
}
