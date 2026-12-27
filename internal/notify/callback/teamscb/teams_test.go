// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package teamscb

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var (
	key   = []byte("test-teams-key-0123456789abcdef0")
	token = base64.StdEncoding.EncodeToString(key)
	at    = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
)

const good = `{"type":"message","id":"m1","timestamp":"2027-01-01T12:00:00.123Z",` +
	`"text":"<at>hadd</at>&nbsp;approve ar_1\n","from":{"name":"mallory","aadObjectId":"00000000-0000-0000-0000-000000000001"},` +
	`"channelData":{"tenant":{"id":"00000000-0000-0000-0000-00000000000a"}}}`

func sign(k []byte, body string) http.Header {
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte(body))
	h := http.Header{}
	h.Set("Authorization", "HMAC "+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return h
}

func verifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(token, func() time.Time { return at })
	require.NoError(t, err)
	return v
}

func TestVerify(t *testing.T) {
	v := verifier(t)
	a, err := v.Verify(sign(key, good), []byte(good))
	require.NoError(t, err)
	require.Equal(t, Action{
		TenantID: "00000000-0000-0000-0000-00000000000a", UserID: "00000000-0000-0000-0000-000000000001",
		Decision: Approve, RequestID: "ar_1",
	}, a)
	_, err = v.Verify(sign(key, good), []byte(good))
	require.ErrorIs(t, err, ErrReplay)

	deny := strings.NewReplacer(`"m1"`, `"m2"`, "approve", "deny").Replace(good)
	a, err = v.Verify(sign(key, deny), []byte(deny))
	require.NoError(t, err)
	require.Equal(t, Deny, a.Decision)
}

func TestVerifyRefuses(t *testing.T) {
	change := func(old, new string) string {
		require.Contains(t, good, old)
		return strings.Replace(good, old, new, 1)
	}
	signed := func(body string) http.Header { return sign(key, body) }
	other := []byte("another-teams-key-0123456789abcd")
	bearer := signed(good)
	bearer.Set("Authorization", strings.Replace(bearer.Get("Authorization"), "HMAC ", "Bearer ", 1))
	tests := []struct {
		name   string
		header http.Header
		body   string
		want   error
	}{
		{"wrong key", sign(other, good), good, ErrSignature},
		{"changed body", signed(good), change("ar_1", "ar_2"), ErrSignature},
		{"no header", http.Header{}, good, ErrSignature},
		{"wrong scheme", bearer, good, ErrSignature},
		{"empty body", http.Header{}, "", ErrPayload},
		{"large body", http.Header{}, strings.Repeat("x", MaxBody+1), ErrPayload},
	}
	for name, c := range map[string]struct {
		body string
		want error
	}{
		"not json":     {`{`, ErrPayload},
		"no id":        {change(`"id":"m1",`, ""), ErrPayload},
		"no timestamp": {change(`"timestamp":"2027-01-01T12:00:00.123Z",`, ""), ErrStale},
		"old":          {change("12:00:00.123Z", "11:54:59Z"), ErrStale},
		"future":       {change("12:00:00.123Z", "12:05:01Z"), ErrStale},
		"no mention":   {change("<at>hadd</at>&nbsp;", ""), ErrPayload},
		"extra words":  {change("approve ar_1", "approve ar_1 please"), ErrPayload},
		"other verb":   {change("approve", "revoke"), ErrPayload},
		"bad request":  {change("ar_1", "ar_1/.."), ErrPayload},
		"no user":      {change("00000000-0000-0000-0000-000000000001", ""), ErrPayload},
		"no tenant":    {change("00000000-0000-0000-0000-00000000000a", "x"), ErrPayload},
	} {
		tests = append(tests, struct {
			name   string
			header http.Header
			body   string
			want   error
		}{name, signed(c.body), c.body, c.want})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifier(t).Verify(tc.header, []byte(tc.body))
			require.ErrorIs(t, err, tc.want)
			require.NotContains(t, err.Error(), "ar_")
			require.NotContains(t, err.Error(), token)
		})
	}
}

func TestReplayMemoryIsBoundedAndExpires(t *testing.T) {
	v := verifier(t)
	for i := range maxSeen {
		require.NoError(t, v.remember(strconv.Itoa(i), at, at.Add(Window)))
	}
	require.ErrorIs(t, v.remember("one more", at, at.Add(Window)), ErrBusy)
	require.NoError(t, v.remember("one more", at.Add(Window+time.Second), at.Add(2*Window)))
}

func TestNewVerifierRefusesBadToken(t *testing.T) {
	for _, s := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		_, err := NewVerifier(s, nil)
		require.ErrorIs(t, err, ErrConfig)
	}
	var v *Verifier
	_, err := v.Verify(http.Header{}, []byte("x"))
	require.ErrorIs(t, err, ErrConfig)
}
