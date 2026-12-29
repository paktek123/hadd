// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeFetcher serves one script and records what it was asked for.
type fakeFetcher struct {
	script []byte
	err    error
	calls  int
}

func (f *fakeFetcher) Fetch(context.Context, string, string, string) ([]byte, error) {
	f.calls++
	return f.script, f.err
}

func (f *fakeFetcher) FileCount(context.Context, string, string) (int, error) { return 1, nil }

func TestVerifier(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := runbook.StoredDefinition{
		Id: "rb_1234567890", ScopeId: "p_1234567890", Name: "restart", Interpreter: "sh",
		SourceCommitSHA: "0123456789abcdef0123456789abcdef01234567", ScriptPath: "a.sh",
	}
	newVerifier := func(t *testing.T, f source.Fetcher) *Verifier {
		v, err := NewVerifier(f, map[string][]string{"ops": {"p_1234567890"}, "none": nil})
		require.NoError(t, err)
		return v
	}

	t.Run("records the hash of the fetched bytes", func(t *testing.T) {
		script := []byte("echo ok\n")
		got, err := newVerifier(t, &fakeFetcher{script: script}).Verify(ctx, d, "ops")
		require.NoError(t, err)
		pin, err := source.NewPin(d.SourceCommitSHA, script)
		require.NoError(t, err)
		assert.Equal(t, pin.ScriptSHA256, got)
	})
	t.Run("nothing is fetched for a repository the scope may not use", func(t *testing.T) {
		for name, c := range map[string]struct{ scope, repo string }{
			"unknown":     {d.ScopeId, "missing"},
			"no scopes":   {d.ScopeId, "none"},
			"other scope": {"p_0000000000", "ops"},
		} {
			f := &fakeFetcher{script: []byte("echo ok\n")}
			other := d
			other.ScopeId = c.scope
			_, err := newVerifier(t, f).Verify(ctx, other, c.repo)
			assert.ErrorIs(t, err, ErrRepository, name)
			assert.Zero(t, f.calls, name)
		}
	})
	t.Run("errors hold no cause and no script text", func(t *testing.T) {
		_, err := newVerifier(t, &fakeFetcher{err: errors.New("https://secret.example.com")}).Verify(ctx, d, "ops")
		assert.ErrorIs(t, err, ErrFetch)
		assert.NotContains(t, err.Error(), "secret.example.com")

		_, err = newVerifier(t, &fakeFetcher{script: []byte("eval \"$CANARY_NAME\"\n")}).Verify(ctx, d, "ops")
		assert.ErrorIs(t, err, ErrScript)
		assert.NotContains(t, err.Error(), "CANARY_NAME")
	})
}

func TestPinnedWithRepository(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := &fakeFetcher{script: []byte("echo ok\n")}
	v, err := NewVerifier(f, map[string][]string{"ops": {scopeA}})
	require.NoError(t, err)
	repo := runbook.NewMemRepository()
	em := &recEmitter{}
	s, err := NewService(repo, em, WithScriptVerifier(v))
	require.NoError(t, err)
	c := admin(t)

	r := pinned("restart")
	r.Repository = "ops"
	d, err := s.CreatePinned(ctx, c, r)
	require.NoError(t, err)
	assert.True(t, d.Verified())
	assert.Equal(t, "ops", d.Repository)
	assert.Equal(t, "ops", em.events[0].Repository)

	// A failed check stores and records nothing.
	f.err = errors.New("unreachable")
	bad := pinned("other")
	bad.Repository = "ops"
	_, err = s.CreatePinned(ctx, c, bad)
	assert.ErrorIs(t, err, ErrFetch)
	r.Version = d.Version
	_, err = s.UpdatePinned(ctx, c, d.Id, r)
	assert.ErrorIs(t, err, ErrFetch)
	assert.Len(t, em.events, 1)
	all, err := repo.List(ctx, scopeA)
	require.NoError(t, err)
	assert.Len(t, all, 1)

	// Dropping the repository drops the verification, with the same pin.
	dropped := pinned("restart")
	dropped.Version = d.Version
	got, err := s.UpdatePinned(ctx, c, d.Id, dropped)
	require.NoError(t, err)
	assert.False(t, got.Verified())
	assert.Empty(t, got.Repository)

	// Without a verifier a repository is refused.
	plain, _, _ := newSvc(t)
	_, err = plain.CreatePinned(ctx, c, r)
	assert.ErrorIs(t, err, ErrRepository)
}
