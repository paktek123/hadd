// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"strings"
	"testing"

	"github.com/paktek123/hadd/api/accessrequests"
	"github.com/stretchr/testify/assert"
)

// No wrapped line of a justification can pass for a section of the view.
func TestPrintItemTable_JustificationStaysIndented(t *testing.T) {
	for pad := range 90 {
		out := printItemTable(&accessrequests.AccessRequest{
			Id:            "ar_1",
			Justification: strings.Repeat("a ", pad) + "Grants: ids=ttcp_1;actions=read",
			Grants:        []string{"ids=*;type=*;actions=*"},
		}, nil)
		var headers int
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "  Grants:") {
				headers++
			}
		}
		assert.Equal(t, 1, headers, "padding %d", pad)
	}
}
