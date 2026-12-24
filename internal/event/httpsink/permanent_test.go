// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package httpsink

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/paktek123/hadd/internal/event/sinkqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSend_PermanentStatus(t *testing.T) {
	for status, permanent := range map[int]bool{
		http.StatusBadRequest:          true,
		http.StatusUnauthorized:        true,
		http.StatusForbidden:           true,
		http.StatusRequestTimeout:      false,
		http.StatusTooManyRequests:     false,
		http.StatusFound:               false,
		http.StatusInternalServerError: false,
		http.StatusServiceUnavailable:  false,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			defer srv.Close()
			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())
			s, err := New(Config{
				Format: FormatJSON, URL: srv.URL, Token: []byte("test-token-123456"), RootCAs: pool,
				AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			})
			require.NoError(t, err)

			err = s.Send(context.Background(), [][]byte{[]byte(`{}`)})
			require.ErrorIs(t, err, ErrDelivery)
			assert.Equal(t, permanent, errors.Is(err, sinkqueue.ErrPermanent))
			assert.NotContains(t, err.Error(), srv.URL)
		})
	}
}
