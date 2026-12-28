// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package upstream prepares the connection and requests of an http target
// session to the application: verified TLS and the injected credential, as set
// out in docs/rfc/http-target.md. Nothing calls it yet.
//
// It fails closed. https is verified against the CA bundle given, or the system
// roots when there is none, and there is no option to skip verification. A
// credential is never sent over http. Errors never contain the credential.
package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// Credential is what the proxy injects: a user name and password (Basic) or a
// token (Bearer), not both.
type Credential struct {
	Username string
	Password string
	Token    string
}

// Config describes the application behind a target.
type Config struct {
	// Scheme is "https" or "http". Empty means "https".
	Scheme string
	// Address is the host and port to dial.
	Address string
	// ServerName is the name the certificate must carry and the host of the Host header sent
	// upstream. Empty means the host of Address.
	ServerName string
	// CA is a PEM bundle that replaces the system roots.
	CA []byte
	// Credential is injected into every request when not nil.
	Credential *Credential
	// DialContext opens the connection to Address. It is required, so that the
	// caller's egress rules apply.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
}

// Upstream sends the requests of one session to the application.
type Upstream struct {
	scheme        string
	address       string
	host          string
	authorization string
	transport     *http.Transport
}

func invalid(msg string) error { return errors.New("http upstream: " + msg) }

// New checks cfg and returns the upstream it describes.
func New(cfg Config) (*Upstream, error) {
	scheme := cfg.Scheme
	if scheme == "" {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(cfg.Address)
	switch {
	case scheme != "https" && scheme != "http":
		return nil, invalid("the scheme must be https or http")
	case err != nil || host == "" || port == "":
		return nil, invalid("the address must be a host and a port")
	case cfg.DialContext == nil:
		return nil, invalid("no dialer")
	case scheme == "http" && cfg.Credential != nil:
		return nil, invalid("a credential can not be sent over http")
	case scheme == "http" && len(cfg.CA) > 0:
		return nil, invalid("a CA bundle has no effect over http")
	}

	name := cfg.ServerName
	if name == "" {
		name = host
	}
	if strings.ContainsAny(name, "/@?# \t\r\n\x00") {
		return nil, invalid("invalid server name")
	}

	u := &Upstream{scheme: scheme, address: cfg.Address, host: name}
	switch {
	case (scheme == "https" && port != "443") || (scheme == "http" && port != "80"):
		// The port is part of the application's origin, so it is part of Host.
		u.host = net.JoinHostPort(name, port)
	case strings.Contains(name, ":"):
		// An IPv6 address is bracketed in a Host header.
		u.host = "[" + name + "]"
	}
	if cfg.Credential != nil {
		if u.authorization, err = cfg.Credential.header(); err != nil {
			return nil, err
		}
	}

	u.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           cfg.DialContext,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       time.Minute,
		MaxIdleConnsPerHost:   4,
	}
	if scheme == "https" {
		u.transport.TLSClientConfig = &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
		if len(cfg.CA) > 0 {
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(cfg.CA) {
				return nil, invalid("the CA bundle holds no certificate")
			}
			u.transport.TLSClientConfig.RootCAs = roots
		}
	}
	return u, nil
}

func (c Credential) header() (string, error) {
	for _, v := range []string{c.Username, c.Password, c.Token} {
		if strings.ContainsAny(v, "\r\n\x00") {
			return "", invalid("the credential contains a line break or NUL")
		}
	}
	basic := c.Username != "" || c.Password != ""
	switch {
	case basic == (c.Token != ""):
		return "", invalid("the credential must be either a user name and password or a token")
	case c.Token != "":
		if strings.ContainsAny(c.Token, " \t") {
			return "", invalid("the token contains white space")
		}
		return "Bearer " + c.Token, nil
	case c.Username == "" || c.Password == "" || strings.Contains(c.Username, ":"):
		return "", invalid("Basic needs a user name without ':' and a password")
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password)), nil
}

// Rewrite aims a request of an httputil.ReverseProxy at the application and
// adds the credential. ReverseProxy has removed the hop-by-hop headers before,
// so a client can not use the Connection header to take the credential off.
func (u *Upstream) Rewrite(pr *httputil.ProxyRequest) {
	pr.Out.URL.Scheme = u.scheme
	pr.Out.URL.Host = u.address
	pr.Out.URL.User = nil
	pr.Out.Host = u.host
	pr.Out.Header.Del("Proxy-Authorization")
	if u.authorization != "" {
		pr.Out.Header.Del("Authorization")
		pr.Out.Header.Set("Authorization", u.authorization)
	}
}

// Transport returns the round tripper that verifies the application.
func (u *Upstream) Transport() http.RoundTripper { return u.transport }

// Close drops idle connections.
func (u *Upstream) Close() { u.transport.CloseIdleConnections() }

// String keeps the credential out of logs that format the value.
func (u *Upstream) String() string { return fmt.Sprintf("%s://%s", u.scheme, u.address) }

// GoString does the same for %#v.
func (u *Upstream) GoString() string { return u.String() }

// String keeps the credential out of logs that format the value.
func (c Credential) String() string { return "[redacted]" }

// GoString does the same for %#v.
func (c Credential) GoString() string { return "[redacted]" }
