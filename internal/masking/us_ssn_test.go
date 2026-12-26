// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUSSSNDetector(t *testing.T) {
	d := USSSNDetector()
	assert.Len(t, d.Find([]byte("ssn 123-45-6789, and 001-01-0001.")), 2)
	for _, in := range []string{
		"000-45-6789", "666-45-6789", "900-45-6789", "123-00-6789", "123-45-0000",
		"123456789", "1234-45-6789", "123-45-67890", "123 45 6789",
	} {
		assert.Empty(t, d.Find([]byte(in)), in)
	}
}

func TestCompileUSSSNRule(t *testing.T) {
	c, err := Compile([]Rule{{ID: "r1", Detector: KindUSSSN, AppliesTo: Selectors{AllTargets: true}, Enabled: true}}, SessionInfo{}, Limits{})
	require.NoError(t, err)
	var out bytes.Buffer
	r, err := c.NewRedactor(&out)
	require.NoError(t, err)
	// Split across two writes, as a terminal stream may be.
	_, err = r.Write([]byte("id=123-45-"))
	require.NoError(t, err)
	_, err = r.Write([]byte("6789 ok\n"))
	require.NoError(t, err)
	require.NoError(t, r.Close())
	assert.Equal(t, "id=[REDACTED:us_ssn] ok\n", out.String())
}
