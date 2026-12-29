// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	nodee "github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/protocol"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// workerKeyAuthType names the gRPC auth info of a worker connection.
const workerKeyAuthType = "worker-key"

// workerKeyAuthInfo holds the key id of the certificate a connection was
// authenticated with.
type workerKeyAuthInfo struct {
	keyId string
}

func (workerKeyAuthInfo) AuthType() string { return workerKeyAuthType }

// peerKeyCredentials adds the authenticated key id of a connection to the gRPC
// peer. It does no handshake: the listener has already authenticated the
// connection, and the connection is passed on unchanged.
type peerKeyCredentials struct{}

// NewPeerKeyCredentials returns the server credentials of the gRPC server that
// serves worker connections.
func NewPeerKeyCredentials() credentials.TransportCredentials { return peerKeyCredentials{} }

func (peerKeyCredentials) ServerHandshake(c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return c, workerKeyAuthInfo{keyId: connectionKeyId(c)}, nil
}

func (peerKeyCredentials) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("server credentials only")
}

func (peerKeyCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: workerKeyAuthType}
}

func (c peerKeyCredentials) Clone() credentials.TransportCredentials { return c }

func (peerKeyCredentials) OverrideServerName(string) error { return nil }

// connectionKeyId returns the key id of a connection authenticated by node
// enrollment, or "" for any other connection.
func connectionKeyId(c net.Conn) string {
	for c != nil {
		switch v := c.(type) {
		case *protocol.Conn:
			if v.Conn == nil {
				return ""
			}
			return peerKeyId(v.ConnectionState())
		case interface{ Unwrap() net.Conn }:
			c = v.Unwrap()
		default:
			return ""
		}
	}
	return ""
}

// subjectKeyIsOwnKey reports whether the subject key id of a worker
// certificate is the certificate's own public key, which is what names the
// worker. The handshake proves possession of the public key only, so a
// certificate whose subject key id holds anything else names nobody.
func subjectKeyIsOwnKey(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	pkix, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	return err == nil && bytes.Equal(pkix, leaf.SubjectKeyId)
}

func peerKeyId(st tls.ConnectionState) string {
	if !st.HandshakeComplete || len(st.PeerCertificates) == 0 || !subjectKeyIsOwnKey(st.PeerCertificates[0]) {
		return ""
	}
	keyId, err := nodee.KeyIdFromPkix(st.PeerCertificates[0].SubjectKeyId)
	if err != nil {
		return ""
	}
	return keyId
}

// PeerKeyId returns the key id of the certificate that authenticated the
// connection of the request in ctx, or "" when there is none. A worker that
// relays a request is the peer, not the worker the request came from.
func PeerKeyId(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	info, ok := p.AuthInfo.(workerKeyAuthInfo)
	if !ok {
		return ""
	}
	return info.keyId
}
