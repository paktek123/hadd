// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCache(t *testing.T) {
	c, err := NewCache[string](2, time.Minute)
	require.NoError(t, err)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	get := func(s string) string { v, _ := c.Get(s); return v }

	c.Put("delete from t where id = 1", "high")
	assert.Equal(t, "high", get("delete from t where id = 1"))
	assert.Empty(t, get("delete from t where id = 2"))

	c.Put("a", "1")
	get("delete from t where id = 1") // now "a" is the least recently used
	c.Put("b", "2")
	assert.Empty(t, get("a"))
	assert.Equal(t, "2", get("b"))

	c.Put("b", "3")
	assert.Equal(t, "3", get("b"))
	now = now.Add(time.Minute)
	assert.Empty(t, get("b"))

	_, err = NewCache[int](0, time.Minute)
	assert.ErrorIs(t, err, ErrInvalidCache)
	_, err = NewCache[int](1, 0)
	assert.ErrorIs(t, err, ErrInvalidCache)
}
