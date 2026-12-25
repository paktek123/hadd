// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package kube relays an already-authorized client connection to a Kubernetes
// API server as raw bytes. TLS is end to end between the client and the API
// server: the worker never terminates or originates it, so it sees neither the
// client's credentials nor the API traffic. It takes all of its inputs as plain
// values. register.go registers a worker proxy handler that refuses every
// session until a session input decoder is installed, so it enables nothing
// by itself.
package kube

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paktek123/hadd/internal/errors"
)

const dialTimeout = 10 * time.Second

// Config describes the API server to connect to.
type Config struct {
	// Address is the host:port of the API server.
	Address string
	// CAPEM and ServerName are the target's stored trust material. The client
	// verifies the API server with them; the relay only refuses a session
	// that lacks them.
	CAPEM      []byte
	ServerName string
}

// Proxy relays connections to a single API server.
type Proxy struct {
	address string
	dialer  func(ctx context.Context, network, addr string) (net.Conn, error)

	active   atomic.Int64
	bytesIn  atomic.Int64 // bytes from the API server to the client
	bytesOut atomic.Int64 // bytes from the client to the API server
}

// New validates cfg and returns a Proxy. No connection is made.
func New(ctx context.Context, cfg Config) (*Proxy, error) {
	const op = "kube.New"
	switch {
	case cfg.Address == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "address is empty")
	case cfg.ServerName == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "server name is empty")
	case len(cfg.CAPEM) == 0:
		return nil, errors.New(ctx, errors.InvalidParameter, op, "ca bundle is empty")
	}
	if _, _, err := net.SplitHostPort(cfg.Address); err != nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "address must be host:port")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cfg.CAPEM) {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "ca bundle contains no valid certificates")
	}
	d := &net.Dialer{Timeout: dialTimeout}
	return &Proxy{address: cfg.Address, dialer: d.DialContext}, nil
}

// ActiveConnections returns the number of connections currently being relayed.
func (p *Proxy) ActiveConnections() int64 { return p.active.Load() }

// BytesRelayed returns the total bytes relayed from the API server to the
// client and from the client to the API server.
func (p *Proxy) BytesRelayed() (fromServer, fromClient int64) {
	return p.bytesIn.Load(), p.bytesOut.Load()
}

// Relay dials the API server and copies bytes unchanged in both directions
// until either side closes or ctx is cancelled. It always closes client.
func (p *Proxy) Relay(ctx context.Context, client net.Conn) error {
	const op = "kube.(Proxy).Relay"
	if client == nil {
		return errors.New(ctx, errors.InvalidParameter, op, "client conn is nil")
	}
	defer client.Close()

	server, err := p.dialer(ctx, "tcp", p.address)
	if err != nil {
		return errors.Wrap(ctx, err, op, errors.WithMsg("dialing api server"))
	}

	p.active.Add(1)
	defer p.active.Add(-1)

	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = server.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, server)
		p.bytesIn.Add(n)
		_ = client.Close()
		_ = server.Close()
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(server, client)
		p.bytesOut.Add(n)
		_ = server.Close()
		_ = client.Close()
	}()
	wg.Wait()
	return nil
}
