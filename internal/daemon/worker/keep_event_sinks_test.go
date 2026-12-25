// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"testing"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/stretchr/testify/assert"
)

func TestKeepEventSinksOpen(t *testing.T) {
	assert.False(t, keepEventSinksOpen(nil))
	assert.False(t, keepEventSinksOpen(&config.Config{}))
	assert.True(t, keepEventSinksOpen(&config.Config{Controller: &config.Controller{}}))
}
