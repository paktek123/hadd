// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A ca_file that cannot be used stops the sink from being built; the system
// roots are never used in its place.
func TestCAFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	require.NoError(t, os.WriteFile(notPEM, []byte("nothing"), 0o600))
	deps := Deps{ResolveSecret: func(string) ([]byte, error) { return []byte("fake-token-0123456789"), nil }}
	for _, ref := range []string{"file://" + notPEM, "file://" + dir + "/missing.pem", "relative.pem", "env://CA"} {
		_, err := NewHTTP(&event.HTTPSinkTypeConfig{URL: "https://c.example.com", Token: "env://T", Format: "json", CAFile: ref}, deps)
		assert.ErrorIs(t, err, ErrBuild, ref)
		_, err = NewOTLP(&event.OTLPSinkTypeConfig{URL: "https://c.example.com", CAFile: ref}, deps)
		assert.ErrorIs(t, err, ErrBuild, ref)
	}
}

// With ca_file the sink trusts a collector signed by that authority.
func TestHTTPDeliversWithCAFile(t *testing.T) {
	var got atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got.Add(1) }))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))

	cfg := httpCfg(srv.URL)
	cfg.CAFile = "file://" + ca
	s, err := NewHTTP(cfg, Deps{ResolveSecret: okSecret})
	require.NoError(t, err)
	_, err = s.Write([]byte(`{"id":"e1"}`))
	require.NoError(t, err)
	require.NoError(t, s.Close(context.Background()))
	assert.EqualValues(t, 1, got.Load())
}
