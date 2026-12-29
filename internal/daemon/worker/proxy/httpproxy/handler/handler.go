// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package handler serves one connection of an http target session as a reverse
// proxy, as set out in docs/rfc/http-target.md. It puts together the browser
// guard, the cookie and redirect rewriting, the verified upstream and the audit
// record. It registers itself as the worker's http handler.
package handler

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/guard"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/requestaudit"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/rewrite"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/upstream"
)

// ErrAudit means a request could not be audited. The connection is closed.
var ErrAudit = errors.New("http proxy: a request could not be audited")

// Config is what one connection needs.
type Config struct {
	SessionId    string
	ConnectionId string
	TargetId     string
	// Expiration is when the session ends. The connection is closed then.
	Expiration time.Time
	// Upstream describes the application. Its DialContext is required.
	Upstream upstream.Config
	// Audit records one request. It is required: after it fails no further
	// request is served on the connection.
	Audit func(context.Context, requestaudit.Record) error
	// Masking masks response bodies. It is nil when the session has no
	// masking rules.
	Masking *Masking
}

// Proxy serves one client connection.
type Proxy struct {
	cfg Config
	// origin is the origin of the application, as a browser would write it.
	origin  string
	up      *upstream.Upstream
	cookies *rewrite.Rewriter
}

// New checks cfg. Nothing is read from or sent to anyone before Serve.
func New(cfg Config) (*Proxy, error) {
	switch {
	case cfg.SessionId == "" || cfg.ConnectionId == "" || cfg.TargetId == "":
		return nil, errors.New("http proxy: missing session, connection or target id")
	case cfg.Audit == nil:
		return nil, errors.New("http proxy: no audit function")
	case !cfg.Expiration.After(time.Now()):
		return nil, errors.New("http proxy: the session has expired")
	}
	up, err := upstream.New(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(cfg.Upstream.Address)
	if err != nil {
		return nil, errors.New("http proxy: invalid upstream address")
	}
	if cfg.Upstream.ServerName != "" {
		host = cfg.Upstream.ServerName
	}
	scheme := cfg.Upstream.Scheme
	if scheme == "" {
		scheme = "https"
	}
	cookies, err := rewrite.New(cfg.TargetId, &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)})
	if err != nil {
		return nil, err
	}
	return &Proxy{cfg: cfg, up: up, cookies: cookies, origin: origin(scheme, host, port)}, nil
}

// origin leaves out the default port of the scheme.
func origin(scheme, host, port string) string {
	host = strings.ToLower(host)
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// Serve answers the requests on conn until the client closes it, ctx is done or
// the session expires, and then closes conn. It returns after every request has
// been audited.
func (p *Proxy) Serve(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("http proxy: no connection")
	}
	ctx, cancel := context.WithDeadline(ctx, p.cfg.Expiration)
	defer cancel()
	defer p.up.Close()

	var mask *masker
	if p.cfg.Masking != nil {
		m, err := newMasker(ctx, p.cfg.SessionId, p.cfg.Masking)
		if err != nil {
			_ = conn.Close()
			return err
		}
		mask = m
		defer func() { _ = m.flush() }()
	}

	l := &oneConn{done: make(chan struct{})}
	l.conn = &notifyConn{Conn: conn, closed: l.done}
	// Cancelling closes the connection, upgraded ones included, and cancels
	// the context of the request in flight and so its upstream connection.
	stop := context.AfterFunc(ctx, func() { _ = l.conn.Close() })
	defer stop()

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			p.up.Rewrite(pr)
			// Only requests that passed guard.Check get here, so an Origin is
			// that of the loopback listener. A request without one gets none.
			if pr.Out.Header.Get("Origin") != "" {
				pr.Out.Header.Set("Origin", p.origin)
			}
			// Trailers would carry headers past the checks on headers.
			pr.Out.Trailer = nil
			p.cookies.Request(pr.Out.Header)
			if mask != nil {
				maskRequest(pr.Out.Header)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// Such a status can not be audited, so it is not passed on.
			if resp.StatusCode > 599 {
				return errors.New("http proxy: invalid upstream status")
			}
			p.cookies.Response(resp.Header)
			if mask != nil {
				return mask.response(resp)
			}
			return nil
		},
		Transport: p.up.Transport(),
		// Errors can quote what the application sent, so they are not logged.
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	var (
		requests sync.WaitGroup
		failed   atomic.Bool
	)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			defer requests.Done()
			if failed.Load() {
				panic(http.ErrAbortHandler)
			}
			body := &countingBody{ReadCloser: r.Body}
			r.Body = body
			res := &response{ResponseWriter: w}
			// Deferred, because ReverseProxy panics when a copy breaks off.
			defer func() {
				status := res.status
				if status == 0 {
					status = http.StatusOK
				}
				rec, err := requestaudit.New(p.cfg.SessionId, p.cfg.ConnectionId, r, status,
					body.n.Load()+res.upgradedIn.Load(), res.written.Load())
				if err == nil {
					// The record is written also when the session is ending.
					err = p.cfg.Audit(context.WithoutCancel(ctx), rec)
				}
				if err != nil || (mask != nil && mask.failed.Load()) {
					failed.Store(true)
					cancel()
				}
			}()
			switch {
			case guard.Check(r) != nil:
				http.Error(res, "request refused", http.StatusForbidden)
			case !allowedUpgrade(r.Header):
				// Another protocol, such as h2c, would carry requests that
				// are not checked or audited one by one.
				http.Error(res, "only websocket upgrades are supported", http.StatusBadRequest)
			case mask != nil && len(r.Header.Values("Upgrade")) > 0:
				// Frames of another protocol are not masked.
				http.Error(res, "upgrades are not supported on a masked target", http.StatusBadRequest)
			case mask != nil && !r.ProtoAtLeast(1, 1):
				// A body cut off by a masking failure would look complete.
				http.Error(res, "HTTP/1.1 is required", http.StatusHTTPVersionNotSupported)
			default:
				rp.ServeHTTP(res, r)
			}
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
	if failed.Load() {
		return ErrAudit
	}
	return nil
}

func allowedUpgrade(h http.Header) bool {
	for _, v := range h.Values("Upgrade") {
		if !strings.EqualFold(strings.TrimSpace(v), "websocket") {
			return false
		}
	}
	return true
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

type countingBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

// response records the status and the number of bytes sent to the client.
type response struct {
	http.ResponseWriter
	status     int
	written    atomic.Int64
	upgradedIn atomic.Int64
}

func (w *response) WriteHeader(status int) {
	// Informational responses come before the real one.
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *response) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.written.Add(int64(n))
	return n, err
}

// Unwrap lets http.ResponseController flush streamed responses.
func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack is used by ReverseProxy to switch protocols.
func (w *response) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.status = http.StatusSwitchingProtocols
	return &upgradedConn{Conn: conn, w: w}, brw, nil
}

type upgradedConn struct {
	net.Conn
	w *response
}

func (c *upgradedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.w.upgradedIn.Add(int64(n))
	return n, err
}

func (c *upgradedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.w.written.Add(int64(n))
	return n, err
}
