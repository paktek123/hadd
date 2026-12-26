// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSyslog_ServerName(t *testing.T) {
	t.Parallel()
	// The test certificate is valid for example.com and 127.0.0.1.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	l, err := tls.Listen("tcp", "127.0.0.1:0", srv.TLS)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				for {
					if _, err := c.Read(buf); err != nil {
						break
					}
				}
				_ = c.Close()
			}()
		}
	}()
	send := func(name string) error {
		s, err := NewSyslog(&event.SyslogSinkTypeConfig{
			Address: l.Addr().String(), ServerName: name, AllowPrivateCIDRs: []string{"127.0.0.0/8"},
		}, Deps{RootCAs: roots})
		require.NoError(t, err)
		_, err = s.Write([]byte(`{"type":"audit"}`))
		require.NoError(t, err)
		return s.Close(t.Context())
	}
	assert.NoError(t, send("example.com"))
	assert.Error(t, send("other.invalid"))
}

func TestSyslogServerName_Refused(t *testing.T) {
	t.Parallel()
	for _, c := range []event.SyslogSinkTypeConfig{
		{Address: "logs.example.com:6514", ServerName: "host:1"},
		{Address: "logs.example.com:6514", ServerName: "a..b"},
		{Address: "logs.example.com:6514", ServerName: strings.Repeat("a", 254)},
		{Address: "logs.example.com:514", ServerName: "logs.example.com", Network: "tcp", InsecurePlaintext: true},
	} {
		assert.Error(t, c.Validate(), c.ServerName)
	}
}
