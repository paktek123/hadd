// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbook

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestShellCommandFlagForms(t *testing.T) {
	for _, line := range []string{
		`sh -c "$RB_CMD"`, `/bin/sh -c "$RB_CMD"`, `sh -ce "$RB_CMD"`, `bash -e -u -c "$RB_CMD"`,
		`bash --norc -c "$RB_CMD"`, `bash -o pipefail -c "$RB_CMD"`, `/usr/bin/env bash -c "$RB_CMD"`,
		`bash --rcfile ./rc -c "$RB_CMD"`, `bash --init-file /tmp/rc -c "$RB_CMD"`,
	} {
		assert.True(t, shellCRE.MatchString(line), line)
	}
	for _, line := range []string{
		`sh script.sh`, `bash --norc script.sh`, `bash --rcfile ./rc script.sh`, `ssh -c aes256-ctr host`, `/opt/sh-tools/run -c x`, `./push -c x`,
	} {
		assert.False(t, shellCRE.MatchString(line), line)
	}
}
