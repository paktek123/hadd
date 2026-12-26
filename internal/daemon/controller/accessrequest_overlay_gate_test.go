// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/stretchr/testify/assert"
)

// With the feature absent or disabled, approved requests must grant nothing.
func TestBuildAccessRequestOverlayDisabled(t *testing.T) {
	for _, ar := range []*config.AccessRequestsConfig{nil, {Enabled: false}} {
		assert.Nil(t, buildAccessRequestOverlay(context.Background(), nil, nil, ar, true))
	}
}

// If the API that revokes requests was not registered, for whatever reason,
// there is no overlay.
func TestBuildAccessRequestOverlayWithoutAPI(t *testing.T) {
	ar := &config.AccessRequestsConfig{Enabled: true}
	assert.Nil(t, buildAccessRequestOverlay(context.Background(), nil, nil, ar, false))
}
