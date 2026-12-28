// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHttpInBrowser(t *testing.T) {
	c := &Command{Func: "http", httpFlags: httpFlags{flagHttpStyle: "Browser"}}
	assert.True(t, c.httpInBrowser())
	c.flagHttpStyle = "curl"
	assert.False(t, c.httpInBrowser())
	c.Func, c.flagHttpStyle = "ssh", "browser"
	assert.False(t, c.httpInBrowser())
}

func TestCheckHttpBrowserFlags(t *testing.T) {
	ok := func() *Command { return &Command{httpFlags: httpFlags{flagHttpScheme: "https"}} }
	require.NoError(t, ok().checkHttpBrowserFlags(nil))
	require.Error(t, ok().checkHttpBrowserFlags([]string{"--new-window"}))
	for name, change := range map[string]func(*Command){
		"exec":   func(c *Command) { c.flagExec = "firefox" },
		"host":   func(c *Command) { c.flagHttpHost = "a.test" },
		"method": func(c *Command) { c.flagHttpMethod = "POST" },
		"scheme": func(c *Command) { c.flagHttpScheme = "file" },
	} {
		t.Run(name, func(t *testing.T) {
			c := ok()
			change(c)
			assert.Error(t, c.checkHttpBrowserFlags(nil))
		})
	}
}

func TestBrowserURL(t *testing.T) {
	for _, tc := range []struct{ scheme, addr, path, want string }{
		{"https", "127.0.0.1:5000", "", "https://127.0.0.1:5000"},
		{"http", "127.0.0.1:5000", "/app", "http://127.0.0.1:5000/app"},
		{"http", "[::1]:5000", "a b?q=1", "http://[::1]:5000/a%20b?q=1"},
	} {
		h := httpFlags{flagHttpScheme: tc.scheme, flagHttpPath: tc.path}
		got, err := h.browserURL(tc.addr)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got)
	}
}

func TestBrowserCommand(t *testing.T) {
	const target = "http://127.0.0.1:5000/a?b=1&c=2"
	for goos, want := range map[string]string{"darwin": "open", "linux": "xdg-open", "windows": "rundll32"} {
		name, args := browserCommand(goos, target)
		assert.Equal(t, want, name)
		assert.Equal(t, target, args[len(args)-1])
	}
}
