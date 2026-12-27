// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package upstreamtls turns a new connection to a PostgreSQL server into a TLS
// connection that verifies the server, before anything about the session or
// its credential is sent. There is no plain text fallback and no option to
// skip verification. Nothing calls it yet.
package upstreamtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// sslRequest is the SSLRequest message: length 8, code 80877103.
var sslRequest = []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}

// ErrRefused means a verified TLS connection could not be made.
var ErrRefused = errors.New("postgres TLS refused")

// Start asks the server on conn for TLS and verifies its certificate chain
// against caPEM and its name against serverName. On success the returned
// connection replaces conn. On error the caller must close conn.
func Start(ctx context.Context, conn net.Conn, caPEM []byte, serverName string) (_ *tls.Conn, retErr error) {
	if conn == nil || serverName == "" {
		return nil, fmt.Errorf("%w: a connection and a server name are required", ErrRefused)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: no CA certificate", ErrRefused)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() && retErr == nil {
			retErr = ctx.Err()
		}
	}()
	if _, err := conn.Write(sslRequest); err != nil {
		return nil, fmt.Errorf("%w: cannot write to the server", ErrRefused)
	}
	// Exactly one byte is read, so nothing sent in plain text after it can be
	// taken as part of the protected session.
	var answer [1]byte
	if _, err := io.ReadFull(conn, answer[:]); err != nil || answer[0] != 'S' {
		return nil, fmt.Errorf("%w: the server does not offer TLS", ErrRefused)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("%w: verification or handshake failed", ErrRefused)
	}
	return tc, nil
}
