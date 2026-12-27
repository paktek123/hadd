// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package upstreamtls

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStart(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	start := func(answer byte, caPEM []byte, name string) error {
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			got := make([]byte, 8)
			if _, err := io.ReadFull(b, got); err != nil {
				return
			}
			assert.Equal(t, sslRequest, got)
			if _, err := b.Write([]byte{answer}); err != nil || answer != 'S' {
				_ = b.Close()
				return
			}
			_ = tls.Server(b, srv.TLS).Handshake()
			_, _ = io.Copy(io.Discard, b)
		}()
		_, err := Start(context.Background(), a, caPEM, name)
		_ = a.Close()
		<-done
		return err
	}

	require.NoError(t, start('S', ca, "example.com"))
	assert.ErrorIs(t, start('N', ca, "example.com"), ErrRefused)
	assert.ErrorIs(t, start('E', ca, "example.com"), ErrRefused)
	assert.ErrorIs(t, start('S', ca, "other.test"), ErrRefused)

	_, err := Start(context.Background(), nil, ca, "example.com")
	assert.ErrorIs(t, err, ErrRefused)
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	_, err = Start(context.Background(), a, []byte("not a certificate"), "example.com")
	assert.ErrorIs(t, err, ErrRefused)
	_, err = Start(context.Background(), a, ca, "")
	assert.ErrorIs(t, err, ErrRefused)
}
