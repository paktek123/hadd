// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbook

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCompileParam_RegexWithNul(t *testing.T) {
	_, err := compileParam(Parameter{Name: "A", Type: TypeString, Regex: "a\x00"})
	assert.ErrorContains(t, err, "invalid RE2 regex")
}
