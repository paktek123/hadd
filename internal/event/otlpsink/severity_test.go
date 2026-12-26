// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package otlpsink

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSend_Severity(t *testing.T) {
	t.Parallel()
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}))
	t.Cleanup(srv.Close)
	s, err := New(Config{
		URL:          srv.URL,
		RootCAs:      srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	})
	require.NoError(t, err)

	require.NoError(t, s.Send(t.Context(), [][]byte{[]byte(`{"type":"error"}`)}))
	assert.Contains(t, got, `"severityNumber":17,"severityText":"ERROR"`)
	require.NoError(t, s.Send(t.Context(), [][]byte{[]byte(`{"type":"audit"}`)}))
	assert.Contains(t, got, `"severityNumber":9,"severityText":"INFO"`)
}
