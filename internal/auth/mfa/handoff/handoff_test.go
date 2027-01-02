// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handoff

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecrets(t *testing.T) {
	v, err := NewSecret()
	require.NoError(t, err)
	other, err := NewSecret()
	require.NoError(t, err)
	assert.NotEqual(t, v, other)
	assert.True(t, Matches(v, Hash(v)))
	assert.False(t, Matches(other, Hash(v)))
	assert.False(t, Matches("short", Hash("short")), "a malformed secret never matches")
	assert.False(t, Matches(v, nil))

	a, err := ComparisonCode(Hash(v))
	require.NoError(t, err)
	assert.Regexp(t, `^[BCDFGHJKLMNPQRSTVWXZ2-9]{4}-[BCDFGHJKLMNPQRSTVWXZ2-9]{4}$`, a)
	again, _ := ComparisonCode(Hash(v))
	assert.Equal(t, a, again)
	_, err = ComparisonCode(nil)
	assert.Error(t, err)
}

func TestListener(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, err := Listen()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, l.Port(), MinPort)
	base := "http://127.0.0.1:" + strconv.Itoa(l.Port())
	code, err := NewSecret()
	require.NoError(t, err)

	type result struct {
		code string
		err  error
	}
	results := make(chan result, 1)
	go func() {
		c, err := l.Wait(ctx)
		results <- result{c, err}
	}()

	do := func(method, url, host string) (int, string) {
		req, err := http.NewRequestWithContext(ctx, method, url, nil)
		require.NoError(t, err)
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, string(b)
	}
	for name, r := range map[string][3]string{
		"wrong path":   {http.MethodGet, "/?code=" + code, ""},
		"wrong method": {http.MethodPost, "/callback?code=" + code, ""},
		"wrong host":   {http.MethodGet, "/callback?code=" + code, "evil.example.com"},
		"bad code":     {http.MethodGet, "/callback?code=abc", ""},
	} {
		status, _ := do(r[0], base+r[1], r[2])
		assert.Equal(t, http.StatusNotFound, status, name)
	}
	status, body := do(http.MethodGet, base+"/callback?code="+code, "")
	assert.Equal(t, http.StatusOK, status)
	assert.NotContains(t, body, code)

	got := <-results
	require.NoError(t, got.err)
	assert.Equal(t, code, got.code)
	res, err := http.Get(base + "/callback?code=" + code)
	if err == nil {
		_ = res.Body.Close()
	}
	assert.Error(t, err, "the listener is closed")
}

func TestListenerCanceled(t *testing.T) {
	l, err := Listen()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = l.Wait(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}
