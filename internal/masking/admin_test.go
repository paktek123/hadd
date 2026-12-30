// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type memoryRules map[string]StoredRuleRecord

func (m memoryRules) Get(_ context.Context, id string) (StoredRuleRecord, error) {
	if r, ok := m[id]; ok {
		return r, nil
	}
	return StoredRuleRecord{}, ErrNotFound
}

func (m memoryRules) Insert(_ context.Context, r StoredRuleRecord) error {
	m[r.Rule.ID] = r
	return nil
}

func (m memoryRules) Update(_ context.Context, r StoredRuleRecord, _ uint32) error {
	m[r.Rule.ID] = r
	return nil
}

func (m memoryRules) Delete(_ context.Context, id string, _ uint32) error {
	delete(m, id)
	return nil
}

func TestAdmin(t *testing.T) {
	ctx := context.Background()
	repo := memoryRules{}
	var covered bool
	var auditErr error
	admin := &Admin{
		Repo:    repo,
		Allowed: func(context.Context, string, string, Verb) (bool, error) { return true, nil },
		Covered: func(context.Context, string, Rule) (bool, error) { return covered, nil },
		Audit:   func(context.Context, RuleChange) error { return auditErr },
		NewID:   func() (string, error) { return "mkr_1", nil },
	}
	rule := Rule{ScopeID: "global", Detector: KindUSSSN, Enabled: true, AppliesTo: Selectors{TargetIDs: []string{"tssh_1"}}}

	auditErr = errors.New("sink down")
	_, err := admin.Create(ctx, "u_1", rule)
	require.ErrorIs(t, err, ErrAuditRefused)
	assert.Empty(t, repo)
	auditErr = nil

	bad := rule
	bad.Detector, bad.Regex = KindRegex, "secret-("
	_, err = admin.Create(ctx, "u_1", bad)
	require.ErrorIs(t, err, ErrInvalidRule)
	assert.NotContains(t, err.Error(), "secret")

	rec, err := admin.Create(ctx, "u_1", rule)
	require.NoError(t, err)

	auditErr = errors.New("sink down")
	next := rec.Rule
	next.Name = "renamed"
	_, err = admin.Update(ctx, "u_1", next, 1)
	require.ErrorIs(t, err, ErrAuditRefused)
	require.ErrorIs(t, admin.Delete(ctx, "u_1", "mkr_1", 1), ErrAuditRefused)
	assert.Equal(t, rec, repo["mkr_1"])
	auditErr = nil

	// Someone the rule covers may change what is written, not what is matched.
	covered = true
	next.Replacement = "[ssn]"
	rec, err = admin.Update(ctx, "u_1", next, 1)
	require.NoError(t, err)
	for name, weaken := range map[string]func(*Rule){
		"disable":  func(r *Rule) { r.Enabled = false },
		"detector": func(r *Rule) { r.Detector = KindEmail },
		"targets":  func(r *Rule) { r.AppliesTo.TargetIDs = []string{"tssh_2"} },
	} {
		weaker := rec.Rule
		weaken(&weaker)
		_, err = admin.Update(ctx, "u_1", weaker, rec.Version)
		assert.ErrorIs(t, err, ErrSeparation, name)
	}
	require.ErrorIs(t, admin.Delete(ctx, "u_1", "mkr_1", rec.Version), ErrSeparation)

	covered = false
	require.NoError(t, admin.Delete(ctx, "u_1", "mkr_1", rec.Version))
	assert.Empty(t, repo)
}
