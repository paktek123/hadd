// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guard

import (
	"bufio"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		line    string
		headers []string
		allowed bool
	}{
		"localhost":           {headers: []string{"Host: localhost:8080"}, allowed: true},
		"IPv4 loopback":       {headers: []string{"Host: 127.0.0.1:8080"}, allowed: true},
		"IPv6 loopback":       {headers: []string{"Host: [::1]:8080"}, allowed: true},
		"IPv6 without port":   {headers: []string{"Host: [::1]"}, allowed: true},
		"same origin":         {headers: []string{"Host: localhost:8080", "Origin: http://localhost:8080", "Sec-Fetch-Site: same-origin"}, allowed: true},
		"typed by the user":   {headers: []string{"Host: localhost:8080", "Sec-Fetch-Site: none"}, allowed: true},
		"rebound name":        {headers: []string{"Host: evil.example.com:8080"}},
		"suffix trick":        {headers: []string{"Host: localhost.example.com"}},
		"other address":       {headers: []string{"Host: 10.0.0.1:8080"}},
		"unspecified address": {headers: []string{"Host: 0.0.0.0:8080"}},
		"no host":             {},
		"other origin":        {headers: []string{"Host: localhost:8080", "Origin: http://evil.example.com"}},
		"other local port":    {headers: []string{"Host: localhost:8080", "Origin: http://localhost:9090"}},
		"https origin":        {headers: []string{"Host: localhost:8080", "Origin: https://localhost:8080"}},
		"null origin":         {headers: []string{"Host: localhost:8080", "Origin: null"}},
		"empty origin":        {headers: []string{"Host: localhost:8080", "Origin: "}},
		"two origins":         {headers: []string{"Host: localhost:8080", "Origin: http://localhost:8080", "Origin: http://localhost:8080"}},
		"same site":           {headers: []string{"Host: localhost:8080", "Sec-Fetch-Site: same-site"}},
		"cross site":          {headers: []string{"Host: localhost:8080", "Sec-Fetch-Site: cross-site"}},
		"two fetch sites":     {headers: []string{"Host: localhost:8080", "Sec-Fetch-Site: none", "Sec-Fetch-Site: none"}},
		"forward proxy":       {line: "GET http://evil.example.com/ HTTP/1.1", headers: []string{"Host: localhost:8080"}},
		"trace":               {line: "TRACE / HTTP/1.1", headers: []string{"Host: localhost:8080"}},
		"lower case trace":    {line: "trace / HTTP/1.1", headers: []string{"Host: localhost:8080"}},
		"track":               {line: "TRACK / HTTP/1.1", headers: []string{"Host: localhost:8080"}},
		"connect":             {line: "CONNECT localhost:22 HTTP/1.1", headers: []string{"Host: localhost:22"}},
	} {
		t.Run(name, func(t *testing.T) {
			line := tc.line
			if line == "" {
				line = "GET /path HTTP/1.1"
			}
			raw := strings.Join(append([]string{line}, tc.headers...), "\r\n") + "\r\n\r\n"
			r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
			require.NoError(t, err)
			if tc.allowed {
				assert.NoError(t, Check(r))
				return
			}
			assert.ErrorIs(t, Check(r), ErrRefused)
		})
	}
	assert.ErrorIs(t, Check(nil), ErrRefused)
}
