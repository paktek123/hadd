// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeReviews struct {
	approved bool
	err      error
	asked    []string
	sum      []byte
}

func (f *fakeReviews) CheckReview(_ context.Context, sessionId, ruleId string, sum []byte) (bool, error) {
	f.asked = append(f.asked, sessionId+" "+ruleId)
	f.sum = sum
	return f.approved, f.err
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
		sum := sha256.Sum256([]byte(cmd))
		assert.Equal(t, sum[:], f.sum)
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
