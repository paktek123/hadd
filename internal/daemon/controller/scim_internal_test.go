// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/paktek123/hadd/internal/cmd/config"
)

func TestNewScimHandler_url(t *testing.T) {
	for _, bad := range []string{
		"http://hadd.example.com", "hadd.example.com", "https://", "https://hadd.example.com/api",
		"https://user@hadd.example.com", "https://hadd.example.com?x=1", "https://hadd.example.com#x",
	} {
		c := &Controller{conf: &Config{RawConfig: &config.Config{Controller: &config.Controller{ScimPublicUrl: bad}}}}
		h, err := newScimHandler(context.Background(), c, nil)
		assert.Error(t, err, bad)
		assert.Nil(t, h, bad)
	}
}
