// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package spmetadata

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuild(t *testing.T) {
	out, err := Build("https://hadd.example.com/<sp>", "https://hadd.example.com/acs?a=1&b=2")
	require.NoError(t, err)
	var d descriptor
	require.NoError(t, xml.Unmarshal(out, &d))
	assert.Equal(t, "https://hadd.example.com/<sp>", d.EntityID)
	assert.True(t, d.SP.WantAssertionsSigned)
	assert.Equal(t, "https://hadd.example.com/acs?a=1&b=2", d.SP.ACS.Location)
	assert.Contains(t, string(out), `urn:oasis:names:tc:SAML:2.0:metadata`)

	for _, bad := range [][2]string{
		{"", "https://a.example.com"}, {strings.Repeat("a", 2000), "https://a.example.com"},
		{"sp", ""}, {"sp", "http://a.example.com"}, {"sp", "https://u@a.example.com"}, {"sp", "https://a.example.com/#x"},
	} {
		out, err := Build(bad[0], bad[1])
		assert.Error(t, err)
		assert.Nil(t, out)
	}
}
