// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An unterminated key block masked at the end of a stream is counted under the
// rule kind, not under the replacement text.
func TestRedactor_partialAtEndReportsKind(t *testing.T) {
	c, err := Compile([]Rule{
		{ID: "r1", Detector: KindPrivateKey, Replacement: "custom-text", AppliesTo: Selectors{AllTargets: true}, Enabled: true},
	}, SessionInfo{}, Limits{})
	require.NoError(t, err)
	got := map[string]int{}
	var out bytes.Buffer
	r, err := c.NewRedactor(&out, WithOnRedact(func(d string, n int) { got[d] += n }))
	require.NoError(t, err)
	_, err = r.Write([]byte("-----BEGIN RSA PRIVATE KEY-----\nabc"))
	require.NoError(t, err)
	require.NoError(t, r.Close())
	assert.Equal(t, map[string]int{string(KindPrivateKey): 1}, got)
}
