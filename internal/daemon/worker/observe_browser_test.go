// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"testing"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewBrowserListener(t *testing.T) {
	newWorker := func(o *config.BrowserObserver) *Worker {
		return &Worker{conf: &Config{RawConfig: &config.Config{Worker: &config.Worker{BrowserObserver: o}}}}
	}

	off := newWorker(nil)
	require.NoError(t, off.newBrowserListener())
	assert.Nil(t, off.browserListener)
	assert.Empty(t, off.browserListener.PublicAddress())

	// A block that is not complete stops the worker rather than being ignored.
	for name, o := range map[string]*config.BrowserObserver{
		"empty":       {},
		"no origins":  {ListenAddress: "127.0.0.1:0", PublicAddress: "worker:9203"},
		"http origin": {ListenAddress: "127.0.0.1:0", PublicAddress: "worker:9203", AllowedOrigins: []string{"http://hadd.example.com"}},
		"no certificate": {
			ListenAddress: "127.0.0.1:0", PublicAddress: "worker:9203", AllowedOrigins: []string{"https://hadd.example.com"},
		},
	} {
		assert.Error(t, newWorker(o).newBrowserListener(), name)
	}
}
