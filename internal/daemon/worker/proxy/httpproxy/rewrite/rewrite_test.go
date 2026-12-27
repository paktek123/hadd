// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rewrite

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRewriter(t *testing.T, id string) *Rewriter {
	t.Helper()
	r, err := New(id, &url.URL{Scheme: "https", Host: "app.example.com"})
	require.NoError(t, err)
	return r
}

func TestCookies(t *testing.T) {
	a, b := newRewriter(t, "ttcp_a"), newRewriter(t, "ttcp_b")

	h := http.Header{}
	h.Add("Set-Cookie", "sid=abc; Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax; Partitioned")
	h.Add("Set-Cookie", "__Host-x=1; Path=/; Secure;  domain = example.com")
	h.Add("Set-Cookie", "nameless")
	h.Add("Set-Cookie", "=value")
	a.Response(h)
	got := h.Values("Set-Cookie")
	require.Len(t, got, 2)
	assert.Equal(t, a.prefix+"sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Partitioned", got[0])
	assert.Equal(t, a.prefix+"__Host-x=1; Path=/; Secure", got[1])

	// Only the cookies of this target go upstream, under their own names.
	req := http.Header{}
	req.Add("Cookie", a.prefix+"sid=abc; local=secret; "+b.prefix+"sid=other")
	req.Add("Cookie", a.prefix+"t=1; "+a.prefix+"=x; "+a.prefix+"noequals")
	a.Request(req)
	assert.Equal(t, []string{"sid=abc; t=1"}, req.Values("Cookie"))

	req = http.Header{"Cookie": {"local=secret; " + a.prefix + "sid=abc"}}
	b.Request(req)
	assert.Empty(t, req.Values("Cookie"))
	assert.NotEqual(t, a.prefix, b.prefix)
	assert.True(t, strings.HasPrefix(a.prefix, "hadd_"))
}

func TestLocation(t *testing.T) {
	r := newRewriter(t, "ttcp_a")
	for in, want := range map[string]string{
		"https://app.example.com/a%2Fb?q=1#f":     "/a%2Fb?q=1#f",
		"https://APP.example.com:443/x":           "/x",
		"https://app.example.com":                 "/",
		"https://app.example.com?q=1":             "/?q=1",
		"https://user:pw@app.example.com/x":       "/x",
		"//app.example.com/x":                     "/x",
		"https://app.example.com//evil.example/x": "/.//evil.example/x",
		"https://app.example.com:8443/x":          "https://app.example.com:8443/x",
		"http://app.example.com/x":                "http://app.example.com/x",
		"https://app.example.com.evil.example/x":  "https://app.example.com.evil.example/x",
		"https://login.example.com/?next=app":     "https://login.example.com/?next=app",
		"/already/relative":                       "/already/relative",
		"mailto:a@example.com":                    "mailto:a@example.com",
	} {
		h := http.Header{"Location": {in}}
		r.Response(h)
		assert.Equal(t, want, h.Get("Location"), in)
	}
}

func TestNewRefuses(t *testing.T) {
	ok := &url.URL{Scheme: "https", Host: "a"}
	_, err := New("", ok)
	require.Error(t, err)
	for _, u := range []*url.URL{nil, {Scheme: "ftp", Host: "a"}, {Scheme: "https"}} {
		_, err := New("ttcp_a", u)
		require.Error(t, err)
	}
}
