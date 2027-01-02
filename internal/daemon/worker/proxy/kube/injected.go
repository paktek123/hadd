// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// bearerProtocol is the websocket subprotocol in which a client can carry a
// token of its own.
const bearerProtocol = "base64url.bearer.authorization.k8s.io."

// injectedConfig is what one connection of a session with an injected
// credential needs.
type injectedConfig struct {
	Config
	// Certificate and PrivateKey are those of the session. The worker presents
	// them to the client, and requires the client to present them.
	Certificate []byte
	PrivateKey  any
	// The injected credential is either Token or the PEM pair
	// ClientCertificate and ClientKey, which is presented to the API server.
	Token             string
	ClientCertificate []byte
	ClientKey         []byte
	// Expiration is when the session ends. The connection is closed then.
	Expiration time.Time
	// Dial opens a connection to the API server.
	Dial func(context.Context) (net.Conn, error)
	// SessionId and ConnectionId are recorded in the audit events.
	SessionId    string
	ConnectionId string
	// Audit writes one audit event. It is required.
	Audit func(context.Context, auditRecord) error
}

// injector ends the client's TLS on one connection and forwards its requests
// to the API server with the injected credential.
type injector struct {
	cfg      injectedConfig
	client   *tls.Config
	upstream *tls.Config
}

func newInjector(cfg injectedConfig) (*injector, error) {
	switch {
	case cfg.Address == "" || cfg.ServerName == "" || len(cfg.CAPEM) == 0:
		return nil, errors.New("kube: missing api server settings")
	case len(cfg.Certificate) == 0 || cfg.PrivateKey == nil:
		return nil, errors.New("kube: missing session certificate")
	case cfg.Token == "" && len(cfg.ClientCertificate) == 0 && len(cfg.ClientKey) == 0:
		return nil, errors.New("kube: the session has no injected credential")
	case cfg.Token != "" && (len(cfg.ClientCertificate) != 0 || len(cfg.ClientKey) != 0):
		return nil, errors.New("kube: the session has two injected credentials")
	case strings.ContainsAny(cfg.Token, " \t\r\n"):
		return nil, errors.New("kube: the injected token is malformed")
	case !cfg.Expiration.After(time.Now()):
		return nil, errors.New("kube: the session has expired")
	case cfg.Dial == nil:
		return nil, errors.New("kube: no dialer")
	case cfg.SessionId == "" || cfg.ConnectionId == "":
		return nil, errors.New("kube: missing session or connection id")
	case cfg.Audit == nil:
		return nil, errors.New("kube: no audit writer")
	case sessionStopper(cfg.SessionId, cfg.Expiration).ctx.Err() != nil:
		return nil, errAuditStopped
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.CAPEM) {
		return nil, errors.New("kube: ca bundle contains no valid certificates")
	}
	var upstreamCertificate func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	if cfg.Token == "" {
		// The parse error is dropped: it must not carry key material.
		pair, err := tls.X509KeyPair(cfg.ClientCertificate, cfg.ClientKey)
		if err != nil {
			return nil, errors.New("kube: the injected client certificate is unusable")
		}
		// Presented whatever authorities the API server lists, so that a
		// mismatch is its refusal and not a silently anonymous request.
		upstreamCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	}
	certificate := bytes.Clone(cfg.Certificate)
	return &injector{
		cfg: cfg,
		client: &tls.Config{
			MinVersion:             tls.VersionTLS12,
			NextProtos:             []string{"http/1.1"},
			SessionTicketsDisabled: true,
			Certificates:           []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: cfg.PrivateKey}},
			// The handshake proves that the client holds the key of the
			// certificate it presents, which has to be the session's.
			ClientAuth: tls.RequireAnyClientCert,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, certificate) {
					return errors.New("kube: not the session certificate")
				}
				return nil
			},
		},
		upstream: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			ServerName: cfg.ServerName,
			NextProtos: []string{"http/1.1"},

			GetClientCertificate: upstreamCertificate,
		},
	}, nil
}

// serve answers the requests on conn until the client closes it, ctx is done
// or the session expires, and then closes conn.
func (i *injector) serve(ctx context.Context, conn net.Conn) {
	ctx, cancel := context.WithDeadline(ctx, i.cfg.Expiration)
	defer cancel()
	// A record that cannot be written ends every connection of the session.
	stopAll := context.AfterFunc(sessionStopper(i.cfg.SessionId, i.cfg.Expiration).ctx, cancel)
	defer stopAll()

	l := &oneConn{done: make(chan struct{})}
	raw := &notifyConn{Conn: conn, closed: l.done}
	l.conn = tls.Server(raw, i.client)
	// Cancelling closes the connection, upgraded ones included, and cancels the
	// context of the request in flight and so its upstream connection.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()

	transport := &http.Transport{
		// The dialer reaches the authorized endpoint and nothing else.
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return i.cfg.Dial(ctx) },
		TLSClientConfig: i.upstream,
		// Upgrades need HTTP/1.1.
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSHandshakeTimeout: dialTimeout,
		DisableCompression:  true,
	}
	defer transport.CloseIdleConnections()

	rp := &httputil.ReverseProxy{
		Rewrite:   i.rewrite,
		Transport: transport,
		// Logs and watches are passed on as they arrive.
		FlushInterval: -1,
		// Errors can quote what was sent, so they are not logged.
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			writeStatus(w, http.StatusBadGateway, "the API server could not be reached or verified")
		},
	}
	var requests sync.WaitGroup
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			defer requests.Done()
			i.handle(ctx, cancel, rp, w, r)
		}),
		BaseContext:                  func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout:            30 * time.Second,
		IdleTimeout:                  5 * time.Minute,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     log.New(io.Discard, "", 0),
	}
	// Serve ends when the connection is closed.
	_ = srv.Serve(l)
	cancel()
	requests.Wait()
}

// rewrite addresses the API server, removes every credential of the client and
// adds the injected token. An injected client certificate is presented by the
// TLS connection instead.
func (i *injector) rewrite(pr *httputil.ProxyRequest) {
	out := pr.Out
	out.URL.Scheme = "https"
	out.URL.Host = i.cfg.Address
	out.Host = i.cfg.ServerName
	// Trailers would carry headers past the changes made here.
	out.Trailer = nil
	for name := range out.Header {
		canonical := http.CanonicalHeaderKey(name)
		if canonical == "Cookie" || canonical == "Proxy-Authorization" || canonical == "Authorization" ||
			strings.HasPrefix(canonical, "X-Remote-") || strings.HasPrefix(canonical, "Impersonate-") {
			delete(out.Header, name)
		}
	}
	if values := out.Header.Values("Sec-Websocket-Protocol"); len(values) > 0 {
		var kept []string
		for _, v := range values {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" && !strings.HasPrefix(strings.ToLower(p), bearerProtocol) {
					kept = append(kept, p)
				}
			}
		}
		out.Header.Del("Sec-Websocket-Protocol")
		if len(kept) > 0 {
			out.Header.Set("Sec-Websocket-Protocol", strings.Join(kept, ", "))
		}
	}
	if i.cfg.Token != "" {
		out.Header.Set("Authorization", "Bearer "+i.cfg.Token)
	}
}

// writeStatus answers with a Kubernetes Status, which kubectl prints.
func writeStatus(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "Status", "apiVersion": "v1", "status": "Failure",
		"message": message, "code": code,
	})
}

// oneConn is a listener that hands out one connection and then waits for it to
// close.
type oneConn struct {
	conn  net.Conn
	done  chan struct{}
	taken atomic.Bool
}

func (l *oneConn) Accept() (net.Conn, error) {
	if l.taken.CompareAndSwap(false, true) {
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

// Close does nothing: the server only calls it when Accept has failed.
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.conn.LocalAddr() }

type notifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}
