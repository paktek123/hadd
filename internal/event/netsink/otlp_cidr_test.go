// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewOTLP_AllowPrivateCIDRs(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	send := func(t *testing.T, allow []string) error {
		s, err := NewOTLP(&event.OTLPSinkTypeConfig{URL: srv.URL, AllowPrivateCIDRs: allow}, Deps{RootCAs: roots})
		require.NoError(t, err)
		_, err = s.Write([]byte(`{"type":"audit"}`))
		require.NoError(t, err)
		return s.Close(t.Context())
	}

	// Loopback is refused by default, so nothing arrives.
	assert.Error(t, send(t, nil))
	assert.Zero(t, hits.Load())
	require.NoError(t, send(t, []string{"127.0.0.0/8"}))
	assert.Equal(t, int32(1), hits.Load())

	_, err := NewOTLP(&event.OTLPSinkTypeConfig{URL: srv.URL, AllowPrivateCIDRs: []string{"0.0.0.0/0"}}, Deps{})
	assert.ErrorIs(t, err, ErrBuild)
}
