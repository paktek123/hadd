// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The count callback feeds audit events, so it must report the detector kind
// and never the rule's replacement text (security decision on #87).
func TestCompiledRedactorCountsByDetectorKind(t *testing.T) {
	all := Selectors{AllTargets: true}
	c, err := Compile([]Rule{
		{ID: "r1", Detector: KindEmail, Replacement: "CANARY-LABEL", AppliesTo: all, Enabled: true},
		{ID: "r2", Detector: KindRegex, Regex: `cust-[0-9]+`, Replacement: "CANARY-LABEL", AppliesTo: all, Enabled: true},
		{ID: "r3", Detector: KindAWSAccessKey, AppliesTo: all, Enabled: true},
	}, SessionInfo{}, Limits{})
	require.NoError(t, err)

	counts := map[string]int{}
	var out bytes.Buffer
	r, err := c.NewRedactor(&out, WithOnRedact(func(d string, n int) { counts[d] += n }))
	require.NoError(t, err)
	_, err = r.Write([]byte("a@example.com cust-42 AKIAIOSFODNN7EXAMPLE"))
	require.NoError(t, err)
	require.NoError(t, r.Close())

	assert.Equal(t, "CANARY-LABEL CANARY-LABEL [REDACTED:aws_access_key]", out.String())
	assert.Equal(t, map[string]int{"email": 1, "regex": 1, "aws_access_key": 1}, counts)
}
