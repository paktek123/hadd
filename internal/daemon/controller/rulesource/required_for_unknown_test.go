// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequiredFor_UnknownCount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	exists := func(_ context.Context, id string) (bool, error) { return id == "tssh_known", nil }

	sel, err := ParseRequiredFor([]string{"tssh_known", "tssh_typo1", "ttcp_typo2", "tssh_typo1"}, 1)
	require.NoError(t, err)
	n, err := sel.UnknownCount(ctx, exists)
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	all, err := ParseRequiredFor("all-targets", 1)
	require.NoError(t, err)
	for _, r := range []RequiredFor{all, {}} {
		n, err = r.UnknownCount(ctx, nil)
		require.NoError(t, err)
		assert.Zero(t, n)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = sel.UnknownCount(cancelled, exists)
	assert.ErrorIs(t, err, ErrTargetLookup)

	var seen []string
	_, err = sel.UnknownCount(ctx, func(_ context.Context, id string) (bool, error) {
		seen = append(seen, id)
		return true, nil
	})
	require.NoError(t, err)
	assert.IsIncreasing(t, seen)

	_, err = sel.UnknownCount(ctx, nil)
	assert.ErrorIs(t, err, ErrTargetLookup)
	_, err = sel.UnknownCount(ctx, func(context.Context, string) (bool, error) {
		return false, errors.New("CANARY")
	})
	require.ErrorIs(t, err, ErrTargetLookup)
	assert.NotContains(t, err.Error(), "CANARY")
}
