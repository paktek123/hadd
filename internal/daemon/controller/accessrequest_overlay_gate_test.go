// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/notify/sender"
	"github.com/stretchr/testify/assert"
)

// With the feature absent or disabled, approved requests must grant nothing.
func TestBuildAccessRequestOverlayDisabled(t *testing.T) {
	for _, ar := range []*config.AccessRequestsConfig{nil, {Enabled: false}} {
		assert.Nil(t, buildAccessRequestOverlay(context.Background(), nil, nil, ar, nil))
	}
}

// A destination that cannot be built also turns the overlay off, because the
// API that revokes requests is then not registered.
func TestBuildAccessRequestOverlayBrokenNotifier(t *testing.T) {
	ar := &config.AccessRequestsConfig{Enabled: true}
	assert.Nil(t, buildAccessRequestOverlay(context.Background(), nil, nil, ar, []sender.Destination{{}}))
}
