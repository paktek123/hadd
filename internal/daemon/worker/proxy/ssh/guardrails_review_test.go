// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/runbook/sessiongate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeReviews struct {
	approved bool
	err      error
	asked    []string
	command  []byte
	// ratedBlocked is whether the last UseApproval was for a blocked command,
	// and coversBlocked whether the approval covers one.
	ratedBlocked, coversBlocked bool
	// during runs while the check is waited for.
	during func()
}

func (f *fakeReviews) CheckReview(_ context.Context, sessionId, ruleId string, command []byte) (bool, error) {
	f.asked = append(f.asked, sessionId+" "+ruleId)
	f.command = command
	if f.during != nil {
		f.during()
	}
	return f.approved, f.err
}

func (f *fakeReviews) UseApproval(_ context.Context, sessionId, ruleId string, command []byte, ratedBlocked bool) (bool, error) {
	f.asked = append(f.asked, "use "+sessionId+" "+ruleId)
	f.command, f.ratedBlocked = command, ratedBlocked
	return f.approved && (!ratedBlocked || f.coversBlocked), f.err
}

func TestGuardrails_Review(t *testing.T) {
	const cmd = "reboot now " + guardCanary
	run := func(t *testing.T, em *guardrails.RecordingEmitter, c ReviewChecker, command string) (bool, []string) {
		t.Helper()
		ft := newFakeTarget(t)
		client, _ := guardSession(t, ft, em, withGuardrailReviews(c))
		sess, err := client.NewSession()
		require.NoError(t, err)
		ok, _ := sess.SendRequest("exec", true, execPayload(command))
		return ok, reqTypes(ft)
	}

	t.Run("approved command runs and is audited", func(t *testing.T) {
		em, f := &guardrails.RecordingEmitter{}, &fakeReviews{approved: true}
		ok, seen := run(t, em, f, cmd)
		assert.True(t, ok)
		assert.Equal(t, []string{"exec"}, seen)
		assert.Equal(t, []string{"s_1 r_rev"}, f.asked)
		assert.Equal(t, []byte(cmd), f.command)
		require.Len(t, em.Events(), 1)
		assert.Equal(t, guardrails.EventReviewUsed, em.Events()[0].Type)
	})

	for name, c := range map[string]*fakeReviews{
		"not approved": {},
		"check failed": {approved: true, err: errors.New("unreachable")},
	} {
		t.Run(name, func(t *testing.T) {
			em := &guardrails.RecordingEmitter{}
			ok, seen := run(t, em, c, cmd)
			assert.False(t, ok)
			assert.Empty(t, seen)
			require.Len(t, em.Events(), 1)
			assert.Equal(t, guardrails.EventReviewRequested, em.Events()[0].Type)
		})
	}

	t.Run("no checker", func(t *testing.T) {
		ok, seen := run(t, &guardrails.RecordingEmitter{}, nil, cmd)
		assert.False(t, ok)
		assert.Empty(t, seen)
	})

	t.Run("approval that cannot be audited", func(t *testing.T) {
		ok, seen := run(t, &guardrails.RecordingEmitter{Err: errors.New("sink down")}, &fakeReviews{approved: true}, cmd)
		assert.False(t, ok)
		assert.Empty(t, seen)
	})

	t.Run("a deny rule is never asked about", func(t *testing.T) {
		f := &fakeReviews{approved: true}
		ok, seen := run(t, &guardrails.RecordingEmitter{}, f, "rm -rf /")
		assert.False(t, ok)
		assert.Empty(t, seen)
		assert.Empty(t, f.asked)
	})
}

func TestGuardrails_ReviewLimitReachedWhileWaiting(t *testing.T) {
	ft := newFakeTarget(t)
	f := &fakeReviews{approved: true}
	client, _ := guardSession(t, ft, &guardrails.RecordingEmitter{}, withGuardrailReviews(f), WithGuardrailBlockLimit(1))
	other, err := client.NewSession()
	require.NoError(t, err)
	f.during = func() { _, _ = other.SendRequest("exec", true, execPayload("rm -rf /")) }
	sess, err := client.NewSession()
	require.NoError(t, err)
	ok, _ := sess.SendRequest("exec", true, execPayload("reboot now"))
	assert.False(t, ok)
	assert.Len(t, f.asked, 1)
	assert.Empty(t, reqTypes(ft))
}

func TestRunbook_IsNeverReleasedByReview(t *testing.T) {
	rt := newRunbookTarget(t, false)
	rules, err := guardrails.Compile([]guardrails.Rule{{
		ID: "r_rev", Name: "review", ScopeID: "o_1", Match: guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "echo"},
		Action: guardrails.ActionRequireReview, Selectors: guardrails.Selectors{AllTargets: true}, Message: "review", Enabled: true,
	}}, guardrails.SessionInfo{TargetID: "tssh_1", ScopeIDs: []string{"o_1"}}, guardrails.Limits{ReviewsSupported: true})
	require.NoError(t, err)
	f := &fakeReviews{approved: true}
	client, _ := startHandle(t, runbookCfg(t, rt, uniqueSession()),
		WithGuardrails(rules, &guardrails.RecordingEmitter{}, WithGuardrailPrincipalId("u_1"), withGuardrailReviews(f)))
	sess, err := client.NewSession()
	require.NoError(t, err)
	assert.Error(t, sess.Run(sessiongate.Command))
	assert.Empty(t, f.asked)
	assert.Equal(t, []string{"env " + runbookValue}, rt.seen(), "the script must not be sent")
}
