// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package slackcb

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var (
	secret = []byte("test-signing-secret-0123456789abcdef")
	at     = time.Unix(1_800_000_000, 0)
)

const good = `{"type":"block_actions","team":{"id":"T01"},"user":{"id":"U01","username":"mallory"},` +
	`"actions":[{"action_id":"hadd_approve","value":"ar_1"}],"response_url":"https://example.invalid/x"}`

func form(payload string) []byte { return []byte(url.Values{"payload": {payload}}.Encode()) }

func sign(key, body []byte, t time.Time) http.Header {
	ts := strconv.FormatInt(t.Unix(), 10)
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "v0:%s:%s", ts, body)
	h := http.Header{}
	h.Set("X-Slack-Request-Timestamp", ts)
	h.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
	return h
}

func verifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(secret, func() time.Time { return at })
	require.NoError(t, err)
	return v
}

func TestVerify(t *testing.T) {
	v := verifier(t)
	body := form(good)
	a, err := v.Verify(sign(secret, body, at), body)
	require.NoError(t, err)
	require.Equal(t, Action{WorkspaceID: "T01", UserID: "U01", Decision: Approve, RequestID: "ar_1"}, a)

	_, err = v.Verify(sign(secret, body, at), body)
	require.ErrorIs(t, err, ErrReplay)

	deny := form(strings.Replace(good, ActionApprove, ActionDeny, 1))
	a, err = v.Verify(sign(secret, deny, at), deny)
	require.NoError(t, err)
	require.Equal(t, Deny, a.Decision)
}

func TestVerifyRefuses(t *testing.T) {
	body := form(good)
	other := []byte("another-signing-secret-0123456789abc")
	twice := sign(secret, body, at)
	twice.Add("X-Slack-Signature", "v0=00")
	tests := []struct {
		name   string
		header http.Header
		body   []byte
		want   error
	}{
		{"wrong secret", sign(other, body, at), body, ErrSignature},
		{"changed body", sign(secret, body, at), form(strings.Replace(good, "ar_1", "ar_2", 1)), ErrSignature},
		{"no headers", http.Header{}, body, ErrSignature},
		{"two signatures", twice, body, ErrSignature},
		{"too old", sign(secret, body, at.Add(-Window-time.Second)), body, ErrStale},
		{"too new", sign(secret, body, at.Add(Window+time.Second)), body, ErrStale},
		{"empty body", sign(secret, nil, at), nil, ErrPayload},
		{"large body", http.Header{}, make([]byte, MaxBody+1), ErrPayload},
	}
	for name, p := range map[string]string{
		"not json":       `{`,
		"other type":     strings.Replace(good, "block_actions", "view_submission", 1),
		"other action":   strings.Replace(good, ActionApprove, "open_url", 1),
		"two actions":    strings.Replace(good, `"actions":[`, `"actions":[{"action_id":"hadd_deny","value":"ar_1"},`, 1),
		"no team":        strings.Replace(good, `{"id":"T01"}`, `null`, 1),
		"bad request id": strings.Replace(good, "ar_1", "ar_1/../x", 1),
	} {
		b := form(p)
		tests = append(tests, struct {
			name   string
			header http.Header
			body   []byte
			want   error
		}{name, sign(secret, b, at), b, ErrPayload})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifier(t).Verify(tc.header, tc.body)
			require.ErrorIs(t, err, tc.want)
			require.NotContains(t, err.Error(), "ar_")
			require.NotContains(t, err.Error(), string(secret))
		})
	}
}

func TestReplayMemoryIsBoundedAndExpires(t *testing.T) {
	now := at
	v, err := NewVerifier(secret, func() time.Time { return now })
	require.NoError(t, err)
	for i := range maxSeen {
		require.NoError(t, v.remember(strconv.Itoa(i), now, now.Add(Window)))
	}
	require.ErrorIs(t, v.remember("one more", now, now.Add(Window)), ErrBusy)
	now = now.Add(Window + time.Second)
	require.NoError(t, v.remember("one more", now, now.Add(Window)))
}

func TestNewVerifierRefusesShortSecret(t *testing.T) {
	for _, s := range [][]byte{nil, []byte("short")} {
		_, err := NewVerifier(s, nil)
		require.ErrorIs(t, err, ErrConfig)
	}
	var v *Verifier
	_, err := v.Verify(http.Header{}, []byte("x"))
	require.ErrorIs(t, err, ErrConfig)
}
