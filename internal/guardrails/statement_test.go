// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvaluateStatement(t *testing.T) {
	c, err := Compile([]Rule{{
		ID: "no-drop", Name: "no-drop", Enabled: true, Action: ActionDeny,
		Match: Match{Kind: MatchRegexp, Pattern: `(?i)drop\s+table`}, Selectors: Selectors{AllTargets: true},
	}}, SessionInfo{}, Limits{})
	require.NoError(t, err)

	long := "select '" + strings.Repeat("a", MaxCommandLen) + "'"
	for statement, want := range map[string]Verdict{
		"select 1":                             VerdictAllow,
		"select 1\r\nfrom t":                   VerdictAllow,
		long:                                   VerdictAllow,
		"DROP TABLE t":                         VerdictBlock,
		"select 1;\r\ndrop\r\ntable t":         VerdictBlock,
		"select 1\rfrom t":                     VerdictBlock,
		"select \x001":                         VerdictBlock,
		"select \xff":                          VerdictBlock,
		strings.Repeat("a", MaxStatementLen+1): VerdictBlock,
	} {
		assert.Equal(t, want, c.EvaluateStatement([]byte(statement)).Verdict, "%.40q", statement)
	}
	// Commands keep the shorter limit and refuse a carriage return.
	assert.Equal(t, VerdictBlock, c.Evaluate([]byte(long)).Verdict)
	assert.Equal(t, VerdictBlock, c.Evaluate([]byte("ls\r\n")).Verdict)
	assert.Equal(t, VerdictBlock, (*Compiled)(nil).EvaluateStatement(nil).Verdict)
}
