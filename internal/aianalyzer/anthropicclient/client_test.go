// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package anthropicclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testKey = "test-key-value"

func reply(stop, text string) string {
	b, _ := json.Marshal(map[string]any{
		"id": "msg_1", "type": "message", "role": "assistant", "model": DefaultModel,
		"stop_reason": stop,
		"content":     []any{map[string]any{"type": "text", "text": text}},
		"usage":       map[string]any{"input_tokens": 1, "output_tokens": 1},
	})
	return string(b)
}

func serve(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	c, err := newClient(Config{APIKey: testKey, BaseURL: s.URL}, s.Client().Transport)
	require.NoError(t, err)
	return c
}

func TestClassify(t *testing.T) {
	// The environment must not change where the key and statement go.
	t.Setenv("ANTHROPIC_BASE_URL", "https://elsewhere.invalid")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "from-env")
	var got map[string]any
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer "+testKey, r.Header.Get("authorization"))
		b, _ := io.ReadAll(r.Body)
		assert.NoError(t, json.Unmarshal(b, &got))
		w.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(w, reply("end_turn", `{"risk":"high"}`))
	})
	l, err := c.Classify(context.Background(), "drop table t")
	require.NoError(t, err)
	assert.Equal(t, aianalyzer.LevelHigh, l)
	assert.Equal(t, DefaultModel, got["model"])
	assert.Equal(t, "default", got["fallbacks"])
	msg, _ := json.Marshal(got["messages"])
	assert.Contains(t, string(msg), `drop table t`)
}

func TestClassifyRefusesBadAnswers(t *testing.T) {
	for name, body := range map[string]string{
		"refusal":       reply("refusal", `{"risk":"low"}`),
		"cut off":       reply("max_tokens", `{"risk":"low"}`),
		"unknown level": reply("end_turn", `{"risk":"none"}`),
		"not json":      reply("end_turn", `low`),
		"empty":         reply("end_turn", ``),
	} {
		t.Run(name, func(t *testing.T) {
			c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("content-type", "application/json")
				_, _ = io.WriteString(w, body)
			})
			l, err := c.Classify(context.Background(), "x")
			assert.ErrorIs(t, err, ErrAnswer)
			assert.Empty(t, l)
		})
	}
}

func TestClassifyRequestFailures(t *testing.T) {
	calls := 0
	c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, testKey)
	})
	_, err := c.Classify(context.Background(), "secret statement")
	require.ErrorIs(t, err, ErrRequest)
	assert.NotContains(t, err.Error(), testKey)
	assert.NotContains(t, err.Error(), "secret statement")
	assert.Equal(t, 1, calls, "no retries")

	redirected := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	t.Cleanup(other.Close)
	c = serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	_, err = c.Classify(context.Background(), "x")
	assert.ErrorIs(t, err, ErrRequest)
	assert.False(t, redirected)
}

func TestPrivateAddressesAreBlocked(t *testing.T) {
	reached := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	t.Cleanup(s.Close)
	tr := guardedTransport()
	tr.TLSClientConfig = s.Client().Transport.(*http.Transport).TLSClientConfig
	c, err := newClient(Config{APIKey: testKey, BaseURL: s.URL}, tr)
	require.NoError(t, err)
	_, err = c.Classify(context.Background(), "x")
	assert.ErrorIs(t, err, ErrRequest)
	assert.False(t, reached)
}

func TestNewRejectsBadConfig(t *testing.T) {
	for _, cfg := range []Config{
		{},
		{APIKey: "  "},
		{APIKey: testKey, BaseURL: "http://api.example.com"},
		{APIKey: testKey, BaseURL: "https://u:p@api.example.com"},
		{APIKey: testKey, BaseURL: "https://api.example.com?k=1"},
		{APIKey: testKey, BaseURL: "api.example.com"},
	} {
		_, err := New(cfg)
		assert.ErrorIs(t, err, ErrInvalidConfig)
	}
	_, err := New(Config{APIKey: testKey})
	assert.NoError(t, err)
}

// A valid answer padded past the limit is refused.
func TestClassifyLimitsResponseSize(t *testing.T) {
	ok := reply("end_turn", `{"risk":"low"}`)
	for name, tc := range map[string]struct {
		size    int
		wantErr error
	}{
		"at the limit": {size: maxResponseBytes},
		"over":         {size: maxResponseBytes + 1, wantErr: ErrRequest},
	} {
		t.Run(name, func(t *testing.T) {
			c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("content-type", "application/json")
				_, _ = io.WriteString(w, ok+strings.Repeat(" ", tc.size-len(ok)))
			})
			l, err := c.Classify(context.Background(), "select 1")
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				assert.Empty(t, l)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, aianalyzer.LevelLow, l)
		})
	}
}
