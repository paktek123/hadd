// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package handshake opens both legs of an RDP connection that the worker
// terminates, in the order docs/rfc/rdp-injection-recording.md gives: it reads
// the client's connection request, signs in to the server with the injected
// credential over verified TLS, and only then answers the client and passes on
// the MCS connect exchange, rewritten. package relay takes over from there.
// Nothing calls it yet.
//
// The client leg uses TLS without Network Level Authentication, which the RFC
// allows only on a loopback listener and only once real RDP clients are shown
// to accept it. FreeRDP 2 and 3 are tested; mstsc is not.
package handshake

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/channels"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/mcsconnect"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/negotiation"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/nla"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/relay"
)

// ErrRefused means a connection must not be opened. The errors carry no
// credential, certificate or packet content.
var ErrRefused = errors.New("rdp connection refused")

// Options are what one connection needs. Every field is required.
type Options struct {
	// ClientCertificate is presented to the user's RDP client.
	ClientCertificate tls.Certificate
	// ServerCA is the PEM bundle that verifies the RDP server. The system
	// roots are never used.
	ServerCA string
	// ServerName is the name the server certificate must carry.
	ServerName string
	// Credential is the injected sign-in.
	Credential nla.Credential
}

// Conns are the two open legs.
type Conns struct {
	Client *tls.Conn
	Server *tls.Conn
	// Channels describes the static channels the client asked for, all of
	// them removed from what the server was sent. It is nil when the client
	// asked for none.
	Channels *channels.Result
	// Relay is what package relay needs to join the two legs.
	Relay relay.Channels
}

// authenticator signs in to the server; tests replace it.
type authenticator func(context.Context, *tls.Conn, nla.Credential) error

// Open performs the handshake on client and server, which are open network
// connections. When ctx ends the handshake fails. On error both connections
// are closed.
func Open(ctx context.Context, client, server net.Conn, opts Options) (*Conns, error) {
	return open(ctx, client, server, opts, nla.Authenticate)
}

func open(ctx context.Context, client, server net.Conn, opts Options, authenticate authenticator) (_ *Conns, retErr error) {
	if client == nil || server == nil {
		for _, c := range []net.Conn{client, server} {
			if c != nil {
				_ = c.Close()
			}
		}
		return nil, ErrRefused
	}
	expire := func() {
		past := time.Unix(1, 0)
		_ = client.SetDeadline(past)
		_ = server.SetDeadline(past)
	}
	stop := context.AfterFunc(ctx, expire)
	defer func() {
		if !stop() && retErr == nil {
			retErr = ctx.Err()
		}
		if retErr != nil {
			_ = client.Close()
			_ = server.Close()
		}
	}()

	roots := x509.NewCertPool()
	switch {
	case opts.ServerName == "", !roots.AppendCertsFromPEM([]byte(opts.ServerCA)):
		return nil, ErrRefused
	case len(opts.ClientCertificate.Certificate) == 0, opts.ClientCertificate.PrivateKey == nil:
		return nil, ErrRefused
	case opts.Credential.User == "" || opts.Credential.Password == "":
		return nil, ErrRefused
	}

	req, err := negotiation.ReadRequest(client)
	if err != nil {
		return nil, err
	}
	// A client that cannot use TLS is told so before the server is contacted.
	if req.Protocols&negotiation.ProtocolSSL == 0 {
		return nil, req.Select(client, negotiation.ProtocolSSL)
	}

	if err := negotiation.Connect(server); err != nil {
		return nil, err
	}
	serverTLS := tls.Client(server, &tls.Config{
		RootCAs:    roots,
		ServerName: opts.ServerName,
		MinVersion: tls.VersionTLS12,
	})
	if err := serverTLS.HandshakeContext(ctx); err != nil {
		return nil, ErrRefused
	}
	if err := authenticate(ctx, serverTLS, opts.Credential); err != nil {
		return nil, err
	}

	// The server accepted the sign-in: the client may now be told to go on.
	clientTLS, err := answer(ctx, req, client, opts.ClientCertificate)
	if err != nil {
		return nil, err
	}

	initial, err := readTPKT(clientTLS)
	if err != nil {
		return nil, err
	}
	// No static channel is kept: none of them is recorded.
	rewritten, err := mcsconnect.Rewrite(initial, negotiation.ProtocolHybrid)
	if err != nil {
		return nil, err
	}
	if _, err := serverTLS.Write(rewritten.PDU); err != nil {
		return nil, ErrRefused
	}

	reply, err := readTPKT(serverTLS)
	if err != nil {
		return nil, err
	}
	var kept []bool
	if rewritten.Channels != nil {
		kept = rewritten.Channels.Kept
	}
	// The client is given back the channels it asked for, as ones it cannot use.
	response, err := mcsconnect.RewriteResponse(reply, req.Protocols, kept)
	if err != nil {
		return nil, err
	}
	if _, err := clientTLS.Write(response.PDU); err != nil {
		return nil, ErrRefused
	}
	allowed := []uint16{response.IOChannel}
	if response.MessageChannel != 0 {
		allowed = append(allowed, response.MessageChannel)
	}
	return &Conns{
		Client: clientTLS, Server: serverTLS, Channels: rewritten.Channels,
		Relay: relay.Channels{Allowed: allowed, Refused: response.Refused},
	}, nil
}

// answer selects TLS without Network Level Authentication for the client and
// completes the TLS handshake with it. The client test against real RDP
// clients uses it too.
func answer(ctx context.Context, req *negotiation.Request, client net.Conn, cert tls.Certificate) (*tls.Conn, error) {
	if err := req.Select(client, negotiation.ProtocolSSL); err != nil {
		return nil, err
	}
	conn := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, ErrRefused
	}
	return conn, nil
}

// readTPKT reads one TPKT packet. Its length field is 16 bits, so no packet
// can ask for more than 64 KiB.
func readTPKT(r io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, ErrRefused
	}
	n := int(binary.BigEndian.Uint16(head[2:]))
	if head[0] != 3 || head[1] != 0 || n <= len(head) {
		return nil, ErrRefused
	}
	pdu := make([]byte, n)
	copy(pdu, head)
	if _, err := io.ReadFull(r, pdu[len(head):]); err != nil {
		return nil, ErrRefused
	}
	return pdu, nil
}
