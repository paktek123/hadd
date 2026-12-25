// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"testing"

	"github.com/paktek123/hadd/api/runbooks"
	"github.com/stretchr/testify/assert"
)

func TestPrintItemTableShowsInputs(t *testing.T) {
	out := printItemTable(&runbooks.Runbook{
		Id: "rb_1234567890",
		Parameters: []*runbooks.RunbookParameter{
			{Name: "SERVICE", Type: "enum", AllowedValues: []string{"api", "web"}, Required: true},
			{Name: "LINES", Type: "int", Min: 1, Max: 100, HasDefault: true, Default: "10"},
			{Name: "NOTE", Type: "string", Regex: "[a-z]+", HasDefault: true, Default: "\u202eabc"},
		},
		Selector: &runbooks.RunbookTargetSelector{TargetIds: []string{"ttcp_1234567890"}, ScopeIds: []string{"p_1234567890"}},
	}, nil)
	assert.Contains(t, out, `    SERVICE: enum, required, one of "api" "web"`)
	assert.Contains(t, out, `    LINES: int, default "10", 1 to 100`)
	assert.Contains(t, out, `    NOTE: string, default "\u202eabc", matching "[a-z]+"`)
	assert.NotContains(t, out, "\u202e")
	assert.Contains(t, out, "  Target Selector:\n    Target IDs: ttcp_1234567890\n    Scope IDs: p_1234567890\n")

	all := printItemTable(&runbooks.Runbook{Selector: &runbooks.RunbookTargetSelector{AllTargets: true}}, nil)
	assert.Contains(t, all, "    All targets\n")

	none := printItemTable(&runbooks.Runbook{Id: "rb_1", Selector: &runbooks.RunbookTargetSelector{}}, nil)
	assert.NotContains(t, none, "Parameters")
	assert.NotContains(t, none, "Target Selector")
}
