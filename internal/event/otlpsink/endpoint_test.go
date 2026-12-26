// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package otlpsink

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The logs path goes on the path of the url, never into its query.
func TestNew_Endpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.com":                  "https://example.com/v1/logs",
		"https://example.com/":                 "https://example.com/v1/logs",
		"https://example.com/otlp/":            "https://example.com/otlp/v1/logs",
		"https://example.com/otlp?tenant=abc":  "https://example.com/otlp/v1/logs?tenant=abc",
		"https://example.com?tenant=a%2Fb&x=1": "https://example.com/v1/logs?tenant=a%2Fb&x=1",
	} {
		s, err := New(Config{URL: in})
		require.NoError(t, err, in)
		assert.Equal(t, want, s.endpoint, in)
	}
}
