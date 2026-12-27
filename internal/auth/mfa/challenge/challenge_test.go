// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package challenge

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChallenge(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	now := time.Unix(1_000_000, 0)
	tok, err := Issue(key, "ampw_1", "acctpw_1", now)
	require.NoError(t, err)
	c, err := Verify(key, tok, "ampw_1", now.Add(Lifetime-time.Second))
	require.NoError(t, err)
	assert.Equal(t, "acctpw_1", c.AccountId)

	other, err := Issue(key, "ampw_1", "acctpw_2", now)
	require.NoError(t, err)
	p, _, _ := strings.Cut(other, ".")
	_, sig, _ := strings.Cut(tok, ".")
	for name, f := range map[string]func() (Claims, error){
		"expired":         func() (Claims, error) { return Verify(key, tok, "ampw_1", now.Add(Lifetime)) },
		"other method":    func() (Claims, error) { return Verify(key, tok, "ampw_2", now) },
		"other key":       func() (Claims, error) { return Verify([]byte(strings.Repeat("x", 32)), tok, "ampw_1", now) },
		"short key":       func() (Claims, error) { return Verify(nil, tok, "ampw_1", now) },
		"swapped claims":  func() (Claims, error) { return Verify(key, p+"."+sig, "ampw_1", now) },
		"line feed":       func() (Claims, error) { return Verify(key, tok+"\n", "ampw_1", now) },
		"carriage return": func() (Claims, error) { return Verify(key, tok+"\r", "ampw_1", now) },
		"no signature":    func() (Claims, error) { return Verify(key, p, "ampw_1", now) },
		"empty":           func() (Claims, error) { return Verify(key, "", "ampw_1", now) },
		"oversized":       func() (Claims, error) { return Verify(key, strings.Repeat("a", 2000), "ampw_1", now) },
	} {
		_, err := f()
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
	_, err = Issue([]byte("short"), "a", "b", now)
	assert.Error(t, err)
	_, err = Issue(key, "", "b", now)
	assert.Error(t, err)
	_, err = Issue(key, "a", strings.Repeat("b", 2000), now)
	assert.Error(t, err)
}

func TestIssue_unique(t *testing.T) {
	key := make([]byte, 32)
	now := time.Unix(1_800_000_000, 0)
	a, err := Issue(key, "ampw_1", "acctpw_1", now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Issue(key, "ampw_1", "acctpw_1", now)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two challenges are the same token")
	}
}
