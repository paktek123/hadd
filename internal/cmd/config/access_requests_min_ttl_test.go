// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAccessRequestsMaxTTLBelowASecond(t *testing.T) {
	_, err := Parse("access_requests {\n enabled = true\n max_ttl = \"500ms\"\n}")
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "max_ttl must be at least 1s")
	}
	_, err = Parse("access_requests {\n enabled = true\n max_ttl = \"1s\"\n}")
	assert.NoError(t, err)
}
