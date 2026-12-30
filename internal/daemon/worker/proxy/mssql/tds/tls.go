// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tds

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
)

// ErrTLS means a verified TLS connection could not be made.
var ErrTLS = errors.New("SQL Server TLS refused")

// handshakeConn carries a TLS handshake inside PRELOGIN packets, as TDS 7.x
// requires, and passes everything through once the handshake is done.
type handshakeConn struct {
	net.Conn
	done    bool
	out, in bytes.Buffer
}

func (c *handshakeConn) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	return c.out.Write(p)
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	if c.done {
		return c.Conn.Read(p)
	}
	if c.out.Len() > 0 {
		if err := WriteMessage(c.Conn, TypePreLogin, 0, c.out.Bytes(), DefaultPacketSize); err != nil {
			return 0, err
		}
		c.out.Reset()
	}
	if c.in.Len() == 0 {
		packet, err := ReadPacket(c.Conn)
		if err != nil {
			return 0, err
		}
		if packet.Type() != TypePreLogin && packet.Type() != TypeResponse || len(packet.Payload()) == 0 {
			return 0, malformed("handshake packet")
		}
		c.in.Write(packet.Payload())
	}
	return c.in.Read(p)
}

// StartTLS makes the TLS connection to a server that answered the PRELOGIN
// with encryption, verifying its chain against caPEM and its name against
// serverName. On error the caller must close conn.
func StartTLS(ctx context.Context, conn net.Conn, caPEM []byte, serverName string) (net.Conn, error) {
	roots := x509.NewCertPool()
	if conn == nil || serverName == "" || !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: a connection, a CA certificate and a server name are required", ErrTLS)
	}
	hc := &handshakeConn{Conn: conn}
	tc := tls.Client(hc, &tls.Config{
		RootCAs: roots, ServerName: serverName,
		// Later messages of TLS 1.3 would arrive unwrapped in the middle of
		// the wrapped handshake.
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		DynamicRecordSizingDisabled: true,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("%w: verification or handshake failed", ErrTLS)
	}
	hc.done = true
	return tc, nil
}
