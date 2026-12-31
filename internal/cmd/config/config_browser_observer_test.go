// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWorkerBrowserObserver(t *testing.T) {
	c, err := Parse(`
worker {
  name = "w1"
  browser_observer {
    listen_address  = "0.0.0.0:9203"
    public_address  = "worker.example.com:9203"
    tls_cert_file   = "/etc/hadd/web.crt"
    tls_key_file    = "/etc/hadd/web.key"
    allowed_origins = ["https://hadd.example.com"]
  }
}`)
	require.NoError(t, err)
	assert.Equal(t, &BrowserObserver{
		ListenAddress:  "0.0.0.0:9203",
		PublicAddress:  "worker.example.com:9203",
		TlsCertFile:    "/etc/hadd/web.crt",
		TlsKeyFile:     "/etc/hadd/web.key",
		AllowedOrigins: []string{"https://hadd.example.com"},
	}, c.Worker.BrowserObserver)

	c, err = Parse(`worker { name = "w1" }`)
	require.NoError(t, err)
	assert.Nil(t, c.Worker.BrowserObserver)
}
