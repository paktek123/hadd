// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbook

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLintSeesExportedAndNestedNames(t *testing.T) {
	for _, script := range []string{
		"rm -rf $RB_HOST\n",
		"rm -rf ${RB_HOST}\n",
		"x=$(cat $RB_HOST)\n",
		"sh -c \"$RB_HOST\"\n",
		"rm -rf ${X:-$RB_HOST}\n",
		"rm -rf ${X:-$HOST}\n",
		"rm -rf ${X:-$(cat $RB_HOST)}\n",
		"rm -rf ${X:-`cat $RB_HOST`}\n",
	} {
		assert.NotEmpty(t, Lint([]byte(script), []string{"HOST"}), script)
	}
	for _, script := range []string{
		"rm -rf \"$RB_HOST\"\n",
		"rm -rf \"${X:-$RB_HOST}\"\n",
		"echo ${#X} # $RB_HOST\n",
	} {
		assert.Empty(t, Lint([]byte(script), []string{"HOST"}), script)
	}
}
